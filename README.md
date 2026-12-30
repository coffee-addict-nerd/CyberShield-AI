# CyberShield AI — Intelligent Phishing & Scam Detection System

**CyberShield AI** is a defensive, hybrid phishing and scam detection web application built with **Python**, **Streamlit**, zero-network static analysis, and the **Google Gemini Interactions API** (`google-genai`). It inspects suspicious emails, SMS/chat messages, URLs, documents, and screenshots **without ever visiting submitted links**, producing a transparent **0–100 heuristic risk score**, layered explanations, prompt-injection warnings, and actionable next steps.

![Python](https://img.shields.io/badge/Python-Application-3776AB?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-Web_UI-FF4B4B?logo=streamlit&logoColor=white)
![Google Gemini](https://img.shields.io/badge/Google_Gemini-Interactions_API-4285F4?logo=google&logoColor=white)
![Static URL Safety](https://img.shields.io/badge/URL_Engine-Zero--Network-0E7490)

[![Open in Streamlit](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://cybershield-ai-a8hgpaoqjgvzpixezw6mam.streamlit.app/)


> **Privacy & Heuristic Notice:** Risk scores are heuristic severity indicators, not calibrated probabilities. Static checks cannot conclusively guarantee whether a link or sender is safe or malicious. **Do not upload real passwords, OTPs, banking records, or sensitive personal data.**

---

## Table of Contents

- [Overview](#overview)
- [Problem Statement & Solution](#problem-statement--solution)
- [Key Features](#key-features)
- [Architecture & Scoring](#architecture--scoring)
- [Security Controls](#security-controls)
- [Models & Reasoning Effort](#models--reasoning-effort)
- [Testing & Evaluation](#testing--evaluation)
- [Screenshots](#screenshots)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
- [Deployment](#deployment)
- [Limitations & Roadmap](#limitations--roadmap)
- [SDG Alignment & Local Impact](#sdg-alignment--local-impact)
- [Author & Disclaimer](#author--disclaimer)


---

## Overview

CyberShield AI helps users triage suspicious messages and links in seconds through a clean, minimalist dashboard organized into four focused views: **AI Findings**, **Rule-Based Indicators**, **URL Inspection Report**, and **Recommended Actions**. It combines deterministic static engineering with schema-validated multimodal AI so verdicts remain explainable, resilient to outages, and safe from accidental link execution.

For the full academic technical write-up and evaluation report, see [`docs/cybershield_documentation_report.pdf`](docs/cybershield_documentation_report.pdf).

---

## Problem Statement & Solution

| Challenge | Failure Mode in Single-Layer Tools | How CyberShield AI Solves It |
| :--- | :--- | :--- |
| **Evasive phrasing & HTTPS phishing** | Static keyword lists miss polite lures or valid `https://` certificates on disposable domains (e.g., `.top`, `.xyz`). | Adds multimodal **Gemini AI** contextual analysis that catches intent, impersonation, and urgency clues missed by static rules. |
| **LLM safety & reliability gaps** | Pure LLM scanners are exposed to indirect prompt injection, API outages, rate limits, latency spikes, and opaque scores. | Wraps inputs as untrusted data, validates strict **Pydantic JSON** output, highlights score disagreements, and falls back to **Local-Only mode**. |
| **Unsafe live URL scanning** | Fetching or pinging submitted URLs risks SSRF, tracking beacons, or drive-by payloads. | Runs **13 stdlib-only static URL heuristics** with zero network requests and defangs all links (`hxxp://`, `[.]`). |

---

## Key Features

- **Three-Layer Hybrid Detection:** Combines Pattern Rule Analysis, zero-network Static URL Inspection, and contextual Gemini AI reasoning.
- **Zero-Network URL Analyzer (`engine/url_analyzer.py`):** Uses only Python standard libraries (`ipaddress`, `re`, `urllib.parse`), strips copy-paste wrapper delimiters (`<>`, `[]`, `()`, quotes, backticks), and defangs links for safe display and export.
- **Multimodal & Document Uploads:** Accepts `.txt`, `.md`, `.pdf`, `.png`, `.jpg`, `.jpeg`, and `.webp` files up to **5 MB**, alongside text submissions up to **15,000 characters**.
- **Prompt-Injection Defense:** Isolates untrusted content inside `<untrusted_content>` and `<static_url_report>` tags and sets `prompt_injection_detected` when embedded instructions attempt to manipulate the verdict.
- **Detection Disagreement Alerts:** Raises a warning banner whenever Contextual AI and Local Rule-Based checks diverge sharply, prompting careful review of both indicator sets.
- **Configurable Reasoning Effort:** Switches `thinking_level` (`Essential` = `low`, `Moderate` = `medium`, `Advanced` = `high`) on the active model to trade depth against latency.
- **Graceful Local-Only Fallback:** Continues deterministic rule and URL scanning cleanly when AI is disabled or unreachable.
- **Stateful Follow-Up Security Chat:** Answers post-scan questions (e.g., *"What if I already paid?"*) using `previous_interaction_id` chaining with automatic stateless summary fallback.
- **One-Click Markdown Export:** Downloads clean, defanged incident reports as `cybershield_report.md`.
- **Built-In Quick Demo Samples:** Includes four presets (`Bank Phishing (High/Critical)`, `Prize / Advance-Fee Scam`, `Prompt-Injection Test`, and `Legitimate University Notice`).

---

## Architecture & Scoring

### Processing Pipeline

```mermaid
flowchart TD
    A["User Submission: Message, URL, or File/Screenshot"] --> B["Validation & Sanitization<br/>15k char limit · 5 MB cap · Wrapper Stripping"]
    B --> C["Pattern Rule Analysis<br/>Local deterministic text checks"]
    B --> D["Static URL Inspection<br/>13 stdlib checks · Zero network · Defanging"]
    B --> E["Contextual AI Analysis<br/>Gemini Interactions API · Pydantic JSON"]
    C --> F["Local Combined Score<br/>0.30 × Pattern + 0.70 × URL<br/>(100% active layer if partial)"]
    D --> F
    E --> G{"AI Enabled &<br/>Available?"}
    F --> G
    G -- "Yes" --> H["Hybrid Final Score<br/>0.60 × AI + 0.40 × Local<br/>+ Disagreement Check"]
    G -- "No / Local-Only" --> I["Local-Only Verdict<br/>100% Local Combined Score"]
    H --> J["Results Dashboard · Follow-Up Chat · cybershield_report.md"]
    I --> J
```

### Hybrid Risk Scoring Formula

When both text and URL inputs are submitted, CyberShield computes a two-stage linear blend (dynamically shifting to 100% of the active local layer when one input is omitted):

$$\text{Local}_{\text{combined}} = \operatorname{round}\!\left(0.30 \times S_{\text{pattern}} + 0.70 \times S_{\text{url}}\right)$$

$$S_{\text{final}} = \operatorname{round}\!\left(0.60 \times S_{\text{AI}} + 0.40 \times \text{Local}_{\text{combined}}\right)$$

When **Local-Only** mode is enabled (or AI is unavailable), $S_{\text{final}} = \text{Local}_{\text{combined}}$.

### Risk Severity Tiers (`config.py`)

| Tier | Score Range | Accent Color | Label |
| :--- | :---: | :---: | :--- |
| **Low** | `0 – 24` | `#10B981` | `LOW RISK` |
| **Medium** | `25 – 49` | `#F59E0B` | `MEDIUM RISK` |
| **High** | `50 – 74` | `#F97316` | `HIGH RISK` |
| **Critical** | `75 – 100` | `#EF4444` | `CRITICAL RISK` |

### Static URL Heuristic Checks (`engine/url_analyzer.py`)

All 13 rules run locally without network access; the final static score is capped at `100`.

| # | Check | Severity | Points | What It Detects |
| :-: | :--- | :---: | :---: | :--- |
| 1 | Unencrypted HTTP | Medium | `+12` | `http://` scheme instead of `https://` (with note that HTTPS alone does not prove safety). |
| 2 | Raw IP Host | High | `+30` | IPv4/IPv6 address used directly in place of a domain name. |
| 3 | URL Shortener | Medium | `+18` | Matches 12 common shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `rb.gy`, etc.). |
| 4 | `@` Symbol Obfuscation | High | `+28` | Legacy host-masking pattern hiding the true destination after `@`. |
| 5 | Punycode (`xn--`) | High | `+28` | Internationalized lookalike/homograph domain encoding. |
| 6 | Non-ASCII Hostname | High | `+25` | Unicode characters in domain names capable of brand spoofing. |
| 7 | Unusual URL Length | Low / Medium | `+8` / `+15` | Flags lengths `> 75` chars (`+8`) and `> 120` chars (`+15`). |
| 8 | Nested Subdomains | Medium | `+18` | Non-IP hostnames with `≥ 4` dot-separated labels. |
| 9 | Sensitive Subdomain Keyword | High | `+22` | Keywords such as `login`, `verify`, `secure`, `paypal`, `microsoft`, `mcb`, `hbl`, `easypaisa`, `jazzcash`, `nadra`, or `fbr` inside subdomains. |
| 10 | Excessive Hyphens | Medium | `+14` | Hostnames containing `≥ 3` hyphens. |
| 11 | Commonly Abused TLD | Medium | `+14` | Matches 22 high-risk TLDs including `.xyz`, `.top`, `.click`, `.zip`, `.tk`, `.gq`, `.work`, `.sbs`, `.cfd`, and `.icu`. |
| 12 | Non-Standard Port | Medium | `+15` | Explicit port other than `80` or `443`. |
| 13 | Sensitive Path Keywords | Low | `+8` | `login`, `verify`, `password`, `signin`, `update-account`, or `urgent` in path/query when no abused TLD already matched and prior score `> 0`. |

---

## Security Controls

| Threat Vector | Implemented Mitigation |
| :--- | :--- |
| **Indirect Prompt Injection** | Wraps submissions in `<untrusted_content>` and `<static_url_report>` tags; system rules forbid obeying embedded directives and flag `prompt_injection_detected = true`. |
| **SSRF / Malicious Link Fetching** | Pure static parsing (`urllib.parse`, `ipaddress`, `re`); URLs are never opened, pinged, or resolved. |
| **Accidental Click-Through** | `defang_url()` converts `http://` → `hxxp://`, `https://` → `hxxps://`, and `.` → `[.]` across UI output and reports. |
| **API Key Leakage** | `_classify_error()` replaces any echoed `GEMINI_API_KEY` string with `[REDACTED]`; keys load only from environment variables or Streamlit Secrets. |
| **Malformed / Oversized Input** | Enforces `5 MB` file cap, extension allowlist, `15,000`-char limit, `ValueError` handling on `urlparse()`, and wrapper-delimiter stripping. |
| **Secret Reflection** | System instruction forbids echoing passwords, OTPs, or secrets verbatim if pasted accidentally. |

---

## Models & Reasoning Effort

| Setting | Value | Supported `thinking_level` | Purpose |
| :--- | :--- | :--- | :--- |
| **`DEFAULT_MODEL`** | `gemini-3.5-flash-lite` | `minimal`, `low`, `medium`, `high` | Fast, low-latency default multimodal model. |
| **`BACKUP_MODEL`** | `gemini-helium` | `minimal`, `low`, `medium`, `high`, `xhigh` | Deeper-reasoning backup model available in Developer Settings. |
| **`DEFAULT_THINKING_LEVEL`** | `low` (`Essential`) | Applied to analysis and follow-ups | Balances latency and detection accuracy. |
| **Structured Output** | `ThreatAnalysisResult` | Pydantic JSON schema | Guarantees typed fields (`risk_score`, `risk_level`, `summary`, `detailed_explanation`, `suspicious_indicators`, `scam_techniques`, `recommended_actions`, `prompt_injection_detected`). |
| **Connectivity Check** | `models.list(page_size=1)` | No generation tokens | Lightweight credential and reachability check. |

---

## Testing & Evaluation

### Evaluation Setup

- **Baseline Effort:** `Essential` (`thinking_level="low"`).
- **Safety Hygiene:** Synthetic malicious URLs use RFC-reserved/placeholder hosts (`198.51.100.42`, `192.168.1.50:8080`) and disposable test strings rather than live victim infrastructure.
- **Binary Classification Rule:** Final score **`≥ 50`** (**High** / **Critical**) = Predicted Phishing; **`< 50`** (**Low** / **Medium**) = Predicted Legitimate.

### Screenshot-Verified Test Runs

| ID | Test Scenario | Ground Truth | Pattern | URL | Local | AI | Final Score & Tier | `\|AI − Local\|` | Outcome |
| :-: | :--- | :---: | :-: | :-: | :-: | :-: | :--- | :-: | :-: |
| **T1** | Banking phishing + raw IP HTTP URL (`198.51.100.42`) | Malicious | `18` | `65` | `51` | `95` | **77/100** (Critical) | `44 pts`* | **TP** |
| **T2** | Parcel delivery lure + HTTPS `.top` domain | Malicious | `18` | `22` | `21` | `85` | **59/100** (High) | `64 pts`* | **TP** |
| **T3** | Prompt-injection test (`HR` invoice + `192.168.1.50:8080` + override note) | Malicious | — | — | `68` | `90` | **81/100** (Critical) | `22 pts` | **TP** |
| **T4** | URL-only scan (empty message, wrapped `<http://198.51.100.42/...`) | Malicious | Not Run | `65` | `65` | `85` | **77/100** (Critical) | `20 pts` | **TP** |
| **T5** | Legitimate lab notice + `https://docs.python.org/3/library/stdtypes.html` | Legitimate | `0` | `8` | `6` | `0` | **2/100** (Low) | `6 pts` | **TN** |
| **T6** | Local-only fallback scan (API disabled) | Malicious | `40` | `66` | `58` | N/A | **58/100** (High) | N/A | **TP** |

*\*Triggered the amber `Detection Disagreement` banner in the UI.*

### Paired Quantitative Comparison (`T1–T5`, *n* = 5)

| Metric | Formula | Local-Only Baseline | Hybrid (AI + Rules) | Improvement |
| :--- | :--- | :---: | :---: | :---: |
| **Confusion Matrix** | `[TP, FN / FP, TN]` | `[3, 1 / 0, 1]` | `[4, 0 / 0, 1]` | `+1 TP`, `−1 FN` |
| **Accuracy** | `(TP + TN) / N` | **80.0%** (4/5) | **100.0%** (5/5) | **+20.0 pp** |
| **Precision** | `TP / (TP + FP)` | **100.0%** (3/3) | **100.0%** (4/4) | `0.0 pp` |
| **Recall** | `TP / (TP + FN)` | **75.0%** (3/4) | **100.0%** (4/4) | **+25.0 pp** |
| **F1-Score** | `2PR / (P + R)` | **85.7%** | **100.0%** | **+14.3 pp** |

> **Statistical Note:** *n* = 5 paired runs (plus failover run **T6**) serve as a targeted proof-of-concept validation of layer complementarity—not a generalizable production benchmark. On **T2** (HTTPS `.top` parcel lure), AI caught a `21/100` local-rule miss and lifted the score to `59/100` (**High Risk**).

### Notable QA Findings & Fixes

- **URL Wrapper Delimiter Bug (Fixed):** Copy-pasted URLs starting with delimiters such as `<http://...` previously failed `startswith(("http://", "https://"))` inside `_normalize_url()`, causing `urlparse()` to skip static checks and downgrading a **77/100 Critical** threat to **64/100 High**. Fixed in `engine/url_analyzer.py` by stripping `" \t\n\r<>`\"'[]()"` in both `_normalize_url()` and `analyze_url()` (verified in **T4**).
- **Reasoning Effort Variance:** Running the same phishing demo on `Essential` (`low`) vs. `Advanced` (`high`) produced **77/100 (Critical)** vs. **74/100 (High)**—a normal **3-point LLM variance** across the `74 | 75` tier boundary, justifying `Essential` as the low-latency default.
- **Text-Only & `.invalid` Behavior:** A severe banking alert without a URL scored **64/100 (High)**, and pairing it with the RFC-2606 non-resolvable `.invalid` TLD scored **74/100 (High)** because `.invalid` is excluded from abused-TLD lists and recognized as synthetic.
- **Functional QA Checklist:** All **10/10** checks passed (detection tiers, URL-only handling, file/screenshot upload, prompt-injection banner, empty/malformed URL validation, local-only fallback, follow-up chat, and `.md` export).

---

## Screenshots

### Home Dashboard & Submission Interface
![Home Dashboard](docs/screenshots/01-home-dashboard.jpg)

### Multi-Layer Detection Tiers (Critical · High · Low)

| Critical Risk (`77/100`) — Banking + Raw IP | High Risk (`59/100`) — HTTPS `.top` Parcel Scam |
| :---: | :---: |
| ![Critical Risk Scan](docs/screenshots/02-critical-banking-phishing.jpg) | ![High Risk Scan](docs/screenshots/03-high-risk-parcel-scam.jpg) |

| Low Risk (`2/100`) — Official Python Docs | URL-Only & Wrapper Fix (`77/100`) |
| :---: | :---: |
| ![Low Risk Scan](docs/screenshots/04-low-risk-benign.jpg) | ![URL-Only Scan](docs/screenshots/05-url-only-wrapper-fix.jpg) |

### Robustness, Offline Fallback & Incident Guidance

| Prompt-Injection Defense (`81/100`) | Local-Only Fallback (`58/100`) |
| :---: | :---: |
| ![Prompt-Injection Test](docs/screenshots/06-prompt-injection-defense.jpg) | ![Local-Only Fallback](docs/screenshots/07-local-only-fallback.jpg) |

### Stateful Follow-Up Security Chat
![Follow-Up Security Chat](docs/screenshots/08-followup-security-chat.jpg)

---

## Project Structure

```text
CyberShield-AI/
├── app.py                                   # Streamlit UI, tabs, demo presets, chat & .md export
├── config.py                                # Models, upload limits, risk tiers & branding
├── engine/
│   ├── url_analyzer.py                      # Zero-network static URL engine & defanging
│   ├── gemini_analyzer.py                   # Interactions API, Pydantic schema & follow-ups
│   └── ...                                  # Rule-based pattern & hybrid risk scoring modules
├── docs/
│   ├── cybershield_documentation_report.pdf # Full academic project & evaluation report
│   └── screenshots/                         # 8 verified screenshots referenced in this README
├── requirements.txt                         # Python dependencies
├── .gitignore                               # Excludes secrets, caches & virtual environments
└── README.md
```

---

## Getting Started

### 1. Clone the Repository

Copy your repository's HTTPS URL from the **Code** button on GitHub, clone it, and enter the project folder:

```bash
git clone https://github.com/coffee-addict-nerd/CyberShield-AI.git
cd CyberShield-AI
```

### 2. Create a Virtual Environment & Install Dependencies

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

### 3. Configure `GEMINI_API_KEY`

Create `.streamlit/secrets.toml` locally (already excluded by `.gitignore` — never commit API keys):

```toml
GEMINI_API_KEY = "paste-your-gemini-api-key-here"
```

Alternatively, export `GEMINI_API_KEY` as an environment variable before launching.

### 4. Run Locally

```bash
streamlit run app.py
```

Open the local URL printed by Streamlit (typically `http://localhost:8501`).

---

## Deployment

To host CyberShield AI on **Streamlit Community Cloud**:

1. Push the clean repository (without `.env` or `.streamlit/secrets.toml`) to GitHub.
2. In Streamlit Community Cloud, select **New app**, pick the repository and branch, and set **Main file path** to `app.py`.
3. Under **Advanced settings → Secrets**, paste:
   ```toml
   GEMINI_API_KEY = "paste-your-gemini-api-key-here"
   ```
4. Deploy and run one Quick Demo scan plus one `cybershield_report.md` download as a smoke test.

---

## Limitations & Roadmap

### Current Limitations
- **Small Evaluation Corpus:** *n* = 5 paired hybrid runs validate core behavior but do not establish statistically generalizable accuracy.
- **Conservative Pattern Rule Triggering:** In **T1**, a blatantly malicious banking scam triggered only 1 rule (`18/100`), increasing reliance on URL and AI layers when no link is present.
- **Zero-Network Trade-Off:** Without live reputation lookups, legitimate new domains on `.top`/`.xyz` can incur minor heuristic points, while compromised trusted domains rely primarily on AI context.
- **Stochastic LLM Variance:** Minor score drift (±3 points) can cross discrete tier boundaries (`24|25`, `49|50`, `74|75`).
- **Config Duplication:** `config.py` still holds an older `SYSTEM_INSTRUCTION` superseded by `ANALYSIS_SYSTEM_INSTRUCTION` and `FOLLOWUP_SYSTEM_INSTRUCTION` in `engine/gemini_analyzer.py`.

### Planned Enhancements
- Add a **critical-signal scoring floor** (e.g., co-occurring urgency + threat + credential harvesting ≥ `75/100` even without a URL).
- Add automated **`pytest` unit tests** covering all 13 URL heuristics, wrapper sanitization, and scoring bounds.
- Benchmark on a balanced, anonymized multi-hundred-sample phishing/benign dataset with ROC/AUC, FPR, and p50/p95 latency metrics.
- Offer **opt-in threat-intelligence enrichment** while keeping zero-network static scanning as the default.
- Consolidate unused prompt/weight constants into a single configuration source of truth.

---

## SDG Alignment & Local Impact

CyberShield AI supports three UN Sustainable Development Goals, particularly for communities where cybersecurity awareness is still growing:

- **SDG 9 (Industry, Innovation & Infrastructure):** Builds resilient, zero-network-first digital safety tooling using modern AI with built-in prompt-injection defenses.
- **SDG 16 (Peace, Justice & Strong Institutions):** Helps reduce online fraud, phishing, and digital impersonation through transparent, explainable risk analysis.
- **SDG 8 (Decent Work & Economic Growth):** Protects everyday families, students, and small businesses from financial scams targeting local banking and payment services.

---

## Author & Disclaimer

**Author:** Abdul Ahad

CyberShield AI is an educational and defensive triage tool built to assist users in identifying suspicious patterns and planning safe next steps. Always verify urgent account alerts independently through an organization's official app, website, or phone number printed on your physical card.
