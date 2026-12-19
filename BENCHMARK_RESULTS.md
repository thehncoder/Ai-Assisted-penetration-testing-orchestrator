# 📊 Benchmark Evaluation Results & Honest Limitations

**AI-Powered Penetration Testing Orchestrator**  
**Author**: Harshit Nigam  
**Last Verified Run**: `43/43` pytest tests passing (including both benchmark harnesses)

> [!IMPORTANT]
> **Real-World Accuracy Status**: **Not yet measured on external live production targets or third-party bug-bounty benchmarks.**  
> All metrics below come from **controlled local test harnesses** (`httpx.ASGITransport` / synthetic JSON responses). Do **not** interpret these numbers as proof of accuracy, 0% false positives, or 0% false negatives against real-world web applications.

---

## 1. End-to-End Pipeline Benchmark (`benchmark/evaluate_pipeline.py`)

This harness runs the **complete 5-wave `VAPTOrchestrator`** (Recon → Surface Mapper → STRIDE Threat Model → all 4 specialist agents → Evidence Vault → Quality Gate → CVSS → Reporter) against a controlled in-process FastAPI application with **22 labeled cases**:
- **11 positive vulnerabilities** (9 in-band exploitable + **2 intentionally hard/out-of-scope flaws** expected to be missed)
- **11 negative false-positive traps** (encoded XSS, JSON-only XSS reflection, SPA catch-all shell, login page trap, 403 admin route, Cloudflare WAF 403 challenge, quoting refusal, sandboxed tool 403, thought-only planner, simulated terminal prose, static OpenAPI schema)

### Measured Results (`reasoning_mode = heuristic`)

| Metric | Measured Value | Notes |
| :--- | :---: | :--- |
| **Total Cases** | **22** | 11 positive, 11 negative |
| **True Positives (TP)** | **9 / 11** | In-band flaws detected & passed Quality Gate |
| **True Negatives (TN)** | **11 / 11** | False-positive traps suppressed |
| **False Positives (FP)** | **0** | Controlled local app only |
| **False Negatives (FN)** | **2** | Expected misses documented below |
| **Precision** | **100.0%** | `TP / (TP + FP)` on this controlled app |
| **Recall** | **81.8%** | `TP / (TP + FN)` (reflects real blindspots) |
| **Specificity** | **100.0%** | `TN / (TN + FP)` on this controlled app |
| **F1-Score** | **0.900** | Balanced F1 |
| **Accuracy** | **90.9%** | `(TP + TN) / Total` |

### Documented Missed Cases (False Negatives)

| Case ID | Endpoint | CWE | Why Missed (Real Architectural Limitation) |
| :--- | :--- | :--- | :--- |
| `E2E-POS-03` | `/api/sqli-blind` | `CWE-89` | Blind/time-based SQLi with no error leak or canary reflection; no boolean-diff or sleep timing oracle implemented. |
| `E2E-POS-11` | `/api/order/checkout-logic` | `CWE-639` | Multi-step authenticated business-logic IDOR requiring session state transitions. |

---

## 2. Legacy Unit Corpus Benchmark (`benchmark/evaluate_benchmark.py`)

Evaluates `AIBrain` (now delegating SQLi, XSS, SSRF, and access-control cases directly to `core/llm_brain.py` instead of duplicate rules) plus category checks for CORS, traversal, AI traps, and static resources against the 30-case synthetic corpus (`benchmark/test_corpus.json`).

- **TP**: `15 / 15` | **TN**: `15 / 15` | **FP**: `0` | **FN**: `0`
- **Precision / Recall / Specificity / Accuracy**: `100.0%` on that synthetic 30-case JSON corpus.
- **Limitation**: Static unit-level corpus only; does **not** exercise crawling, HTTP transport, headers, or live application state. Use the **End-to-End Pipeline Benchmark** above as the primary regression indicator.

---

## 3. Known Technical Limitations & Out-of-Scope Vectors

1. **Default Reasoning Mode Is Heuristic**: Unless `VAPT_AI_PROVIDER` (`openai`, `openai-compatible`, `ollama`, `anthropic`, or `gemini`) and required credentials are configured, the orchestrator runs deterministic rule-based analysis (`reasoning_mode="heuristic"`).
2. **No Blind / Out-of-Band (OOB) Detection**: Time-based blind SQLi, blind SSRF/XXE, and DNS callback vulnerabilities (e.g., Interactsh / Burp Collaborator) are out of scope.
3. **No Authenticated Multi-Step Workflows / Race Conditions**: Does not drive headless browsers, OAuth login flows, or concurrent state-machine race tests.
4. **No OpenAPI Schema Parsing Yet**: `/openapi.json` is probed during fuzzing, not parsed for method/schema discovery.
5. **TLS Verification Disabled by Default**: HTTP clients currently use `verify=False` to handle self-signed lab targets; certificate validation should be made configurable for production audits.
6. **External Real-World Accuracy Unmeasured**: Benchmarks have not yet been executed against live third-party vulnerable labs (e.g., OWASP Juice Shop, DVWA, WebGoat) with audited FP/FN tallies.
7. **Evidence Hashing vs. Vulnerability Truth**: Full 64-character SHA-256 hashes plus `EvidenceVault` membership checks prove **artifact integrity inside the runtime vault**, not semantic certainty that a remote target is vulnerable.
