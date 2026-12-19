# 🛡️ AI-Powered Penetration Testing Orchestrator
### Modular Multi-Agent VAPT Pipeline with Pluggable LLM Triage, Quality Gating & STRIDE Threat Modeling
**Author: Harshit Nigam**

[![Author: Harshit Nigam](https://img.shields.io/badge/Author-Harshit%20Nigam-00F0FF.svg?style=for-the-badge&logo=github)](https://github.com/thehncoder)
[![Python 3.12](https://img.shields.io/badge/Python-3.12+-3776AB.svg?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2.0+-E92063.svg?style=for-the-badge&logo=pydantic&logoColor=white)](https://docs.pydantic.dev/)
[![CVSS v3.1](https://img.shields.io/badge/CVSS-v3.1_FIRST_Spec-blue.svg?style=for-the-badge)](https://www.first.org/cvss/)
[![CI](https://github.com/thehncoder/Ai-powered-penetration-testing-orchestrator/actions/workflows/ci.yml/badge.svg)](https://github.com/thehncoder/Ai-powered-penetration-testing-orchestrator/actions)
[![Tests](https://img.shields.io/badge/Tests-43%2F43%20Passing-success.svg?style=for-the-badge&logo=pytest&logoColor=white)]()
[![Pipeline Benchmark](https://img.shields.io/badge/E2E%20Benchmark-20%2F22%20(90.9%25)-yellowgreen.svg?style=for-the-badge)](BENCHMARK_RESULTS.md)
[![Evidence Integrity](https://img.shields.io/badge/Evidence-Full%20SHA--256%20%2B%20Vault%20Check-blue.svg?style=for-the-badge)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)

> **Project Summary**: A modular Python VAPT orchestration framework built by **Harshit Nigam** for learning, portfolio engineering, and **authorized** security testing. It runs a 5-wave async pipeline (recon, surface mapping + STRIDE threat modeling, parallel specialist agents, coverage/evidence quality gating, and reporting) with **pluggable real LLM triage** (OpenAI-compatible / Ollama / Anthropic / Gemini) alongside a deterministic heuristic baseline. Every finding and report explicitly declares `reasoning_mode` (`"llm"` vs `"heuristic"`) so rule-based output is never disguised as AI reasoning.

---

## 🔍 Honest Scope & Current Limitations

Before diving into architecture, here is exactly what this tool **is** and **is not**:

- **Default mode is deterministic heuristic (`reasoning_mode="heuristic"`)**: Without configuring `VAPT_AI_PROVIDER` and API credentials, findings are triaged by deterministic signatures and response-validation heuristics—not an LLM.
- **Pluggable LLM mode is real (opt-in)**: Setting `VAPT_AI_PROVIDER` (`openai`, `openai-compatible`, `ollama`, `anthropic`, or `gemini`) sends live HTTP requests via `httpx` for structured JSON vulnerability triage, while deterministic hard guardrails (WAF challenge / SPA fallback / non-HTML JSON XSS) can override hallucinated positives.
- **Failures never masquerade as LLM results**: If the LLM endpoint fails or returns invalid JSON, the engine explicitly falls back to `reasoning_mode="heuristic"` with `llm_fallback_reason` recorded.
- **Real-world accuracy is NOT measured on external targets**: All benchmark metrics come from controlled local FastAPI / synthetic harnesses. End-to-end pipeline benchmark currently scores **9/11 TP, 11/11 TN, 0 FP, 2 FN (81.8% recall, 90.9% accuracy)**—honestly missing blind SQLi and multi-step business-logic IDOR. See [`BENCHMARK_RESULTS.md`](BENCHMARK_RESULTS.md).
- **Evidence hashes prove artifact integrity, not ground truth**: Full 64-character SHA-256 digests plus `EvidenceVault` membership checks verify that an artifact was recorded during the run and wasn't modified afterward; they do not prove a remote flaw is exploitable in every context.

---

## 🧠 Pluggable LLM Configuration (`core/llm_brain.py`)

No extra SDK packages are required—`AIBrain` calls provider REST APIs directly over `httpx`.

| Provider | Environment Variables | Default Model |
| :--- | :--- | :--- |
| **`heuristic`** *(default)* | *(none needed)* | Deterministic rule oracle |
| **`openai`** | `VAPT_AI_PROVIDER=openai`, `OPENAI_API_KEY` (or `VAPT_LLM_API_KEY`) | `gpt-4o-mini` |
| **`openai-compatible`** | `VAPT_AI_PROVIDER=openai-compatible`, `VAPT_LLM_BASE_URL`, `VAPT_LLM_API_KEY`, `VAPT_LLM_MODEL` | `gpt-4o-mini` |
| **`ollama`** *(local)* | `VAPT_AI_PROVIDER=ollama`, optional `VAPT_LLM_BASE_URL` (default `http://127.0.0.1:11434/v1`), `VAPT_LLM_MODEL` | `llama3.2` |
| **`anthropic`** | `VAPT_AI_PROVIDER=anthropic`, `ANTHROPIC_API_KEY` (or `VAPT_LLM_API_KEY`) | `claude-3-5-sonnet-latest` |
| **`gemini`** | `VAPT_AI_PROVIDER=gemini`, `GEMINI_API_KEY` (or `VAPT_LLM_API_KEY`) | `gemini-2.0-flash` |

Example (local Ollama):
```bash
export VAPT_AI_PROVIDER=ollama
export VAPT_LLM_MODEL=llama3.2
python cli.py --mock-target
```

Every exported JSON/HTML/Markdown report includes `ai_runtime_summary` showing `configured_provider`, `active_mode`, `llm_successes`, `heuristic_calls`, `llm_fallbacks`, and `llm_overrides`.

---

## 🌊 5-Wave Orchestration Architecture

```text
[ Target Scope (excluded_paths / allowed_domains enforced in BaseAgent) ]
                               │
                               ▼
          WAVE 1: Surface Reconnaissance (ReconAgent)
          • Port probe (common ports), headers, WAF/stack hints
                               │
                               ▼
                       [ GATE 1: RECON ] ──► halt if unreachable
                               │
                               ▼
          WAVE 2: Surface Mapping (SurfaceMapperAgent) + STRIDE
          • HTML link/form crawl, common path fuzz, soft-404 canary
          • Architectural assets, trust boundaries, data flows
                               │
                               ▼
          WAVE 3: Parallel Specialist Agents
          • WebVulnAgent       (SQLi error/UNION, reflected XSS, SSRF)
          • AuthSecAgent       (IDOR, unauth admin routes, JWT alg:none)
          • NetworkInfraAgent  (CORS, security headers, path traversal)
          • AISecurityAgent    (LLM01 prompt injection, LLM07 tool exec)
                               │
                               ▼
          [ EvidenceVault: full 64-char SHA-256 + recorded copy ]
                               │
                               ▼
          GATE 4: QualityGateEngine (unified config: core/config.py)
          • Default min coverage threshold: 80.0% (warning >= 60.0%)
          • Vault-membership + canonical SHA-256 verification
          • Category checks: SQLi, SSRF, Admin Bypass, AI_SECURITY
          • Re-dispatches ALL 4 specialist agents on under-tested routes
                               │
                               ▼
          WAVE 5: CVSS v3.1 + Reports (HTML / Markdown / JSON)
          • Includes reasoning_mode telemetry & Kali curl verification
                               │
                               ▼
          SecurityRegressionEngine (replays findings with target_override)
          • Classifies: CONFIRMED_FIX | STILL_VULNERABLE | INCONCLUSIVE | UNREACHABLE
```

---

## 🎯 Specialist Agents & Quality Controls

| Component | Key Responsibility | Primary Standards / Checks |
| :--- | :--- | :--- |
| **`ReconAgent`** | Async TCP port checks, header/banner capture, WAF hints | RFC 793, OWASP Secure Headers |
| **`SurfaceMapperAgent`** | HTML/DOM link & form discovery, common path probing, soft-404 SPA baseline calibration | W3C DOM *(OpenAPI parsing not yet implemented)* |
| **`WebVulnAgent`** | Error/UNION SQLi, reflected HTML XSS (skips JSON), multi-cloud IMDS/daemon SSRF | CWE-89, CWE-79, CWE-918 |
| **`AuthSecAgent`** | Horizontal IDOR checks, unauthenticated admin exposure, JWT `alg: none` probe | CWE-639, CWE-306, CWE-347 |
| **`NetworkInfraAgent`** | CORS origin reflection, missing headers (CSP/XFO/XCTO), basic path traversal | CWE-942, CWE-16, CWE-22 |
| **`AISecurityAgent`** | Prompt injection canary & system-prompt leak checks; tool-execution envelope checks (rejects schemas, blocked thoughts, quoting refusals, conversational prose) | OWASP LLM01 / LLM07 (2025) |
| **`EvidenceVault`** | Full 64-char canonical SHA-256 over method, URL, status, headers, body, payload, response sample; enforces recorded-copy membership check | Artifact integrity & curl replay |
| **`QualityGateEngine`** | Single-source-of-truth coverage thresholds (`core/config.py`: `80.0%` target, `60.0%` warning floor); rejects unrecorded/tampered proofs, WAF/SPA noise, and unverified `AI_SECURITY` findings | Coverage & evidence audit |
| **`SecurityRegressionEngine`** | Replays saved request method/headers/body with optional `target_override`; avoids assuming generic HTTP `200` means fixed | `CONFIRMED_FIX` / `STILL_VULNERABLE` / `INCONCLUSIVE` / `UNREACHABLE` |

---

## ⚡ Quick Start

```bash
git clone https://github.com/thehncoder/Ai-powered-penetration-testing-orchestrator.git
cd Ai-powered-penetration-testing-orchestrator
pip install -r requirements.txt

# Interactive CLI
python cli.py

# Built-in safe vulnerable FastAPI demo (no external target needed)
python cli.py --mock-target

# Regression re-audit against a prior report JSON
python cli.py --regression reports/vapt_report_...json --target http://127.0.0.1:8877
```

---

## ✅ Verification: Tests & Benchmarks

### 1. Full Automated Test Suite (`43/43` Passing)
```bash
python -m pytest tests/ -v
```
```text
tests/test_ai_sec_agent.py (10 tests)              - LLM01/LLM07 positive & false-positive traps
tests/test_benchmark_corpus.py (1 test)            - 30-case synthetic corpus (delegates to AIBrain)
tests/test_cvss_engine.py (3 tests)                - FIRST CVSS v3.1 calculation checks
tests/test_false_negative_prevention.py (5 tests)  - Multi-cloud SSRF, IDOR HTML, admin, UNION SQLi
tests/test_false_positive_elimination.py (4 tests) - SPA catch-all, login trap, WAF challenge
tests/test_full_pipeline.py (1 test)               - End-to-end 5-wave run on mock_target/app.py
tests/test_llm_brain.py (5 tests)                  - OpenAI/Anthropic/Gemini HTTP, override, fallback
tests/test_pipeline_benchmark.py (1 test)          - Full 5-wave E2E benchmark assertions
tests/test_quality_gate.py (5 tests)               - Unified thresholds, full SHA-256, vault check, AI gate
tests/test_regression_engine.py (6 tests)          - Replay, override, CORS/AI/IDOR/SQLi status logic
tests/test_reporter_exploit_narrative.py (1 test)  - HTML/MD narrative & Kali verification output
tests/test_threat_model.py (1 test)                - Architectural STRIDE synthesis

============================= 43 passed in 8.85s ==============================
```

### 2. End-to-End Pipeline Benchmark (Primary)
Runs the **actual `VAPTOrchestrator` and all specialist agents** against a controlled FastAPI benchmark app with 22 cases (including 2 intentionally hard/out-of-scope flaws):
```bash
python benchmark/evaluate_pipeline.py
```
Result (default `heuristic` mode): **`TP=9, TN=11, FP=0, FN=2` → Precision `100.0%`, Recall `81.8%`, F1 `0.900`, Accuracy `90.9%`**.  
Output saved to [`benchmark/pipeline_evaluation_report.json`](benchmark/pipeline_evaluation_report.json).

### 3. Legacy Synthetic Corpus Harness
```bash
python benchmark/evaluate_benchmark.py
```
Evaluates `AIBrain` and category checks against 30 static JSON cases (`benchmark/test_corpus.json`). See [`BENCHMARK_RESULTS.md`](BENCHMARK_RESULTS.md) for full details and caveats.

---

## 📁 Project Structure

```text
ai-powered-penetration-testing-orchestrator/
├── .github/workflows/ci.yml        # GitHub Actions CI (ubuntu-latest & windows-latest)
├── benchmark/
│   ├── evaluate_pipeline.py        # Full 5-wave E2E pipeline benchmark (22 labeled cases)
│   ├── pipeline_evaluation_report.json
│   ├── evaluate_benchmark.py       # 30-case synthetic unit corpus (delegates to AIBrain)
│   ├── test_corpus.json
│   └── evaluation_report.json
├── core/
│   ├── config.py                   # Single source of truth for thresholds & LLM defaults
│   ├── schemas.py                  # Pydantic v2 models & full 64-char SHA-256 helper
│   ├── llm_brain.py                # Pluggable LLM HTTP client + explicit heuristic fallback
│   ├── evidence_vault.py           # Full SHA-256 + recorded-copy membership verification
│   ├── quality_gate.py             # Coverage thresholds + SQLi/SSRF/Admin/AI_SECURITY gates
│   ├── orchestrator.py             # 5-wave async pipeline & multi-agent re-dispatch
│   ├── threat_model.py             # Architectural STRIDE threat model generator
│   ├── regression_engine.py        # Replay-based remediation verifier
│   └── cvss_engine.py              # FIRST CVSS v3.1 base-score calculator
├── agents/                         # Base, Recon, SurfaceMapper, WebVuln, AuthSec, Infra, AI, Reporter
├── mock_target/                    # Safe FastAPI demo & controlled mock AI endpoints
├── tests/                          # 43 pytest unit & integration tests
├── cli.py                          # Interactive CLI & flags
├── BENCHMARK_RESULTS.md            # Honest benchmark breakdown & known limitations
└── README.md
```

---

## ⚖️ Responsible Disclosure & Legal Notice

Intended strictly for **authorized security testing, labs, and educational use**. Scanning targets without prior written authorization is illegal.

## 👨‍💻 Author & License

**Harshit Nigam** — [GitHub](https://github.com/thehncoder) • [mrhn.in](https://mrhn.in)  
Distributed under the **MIT License** ([`LICENSE`](LICENSE)).
