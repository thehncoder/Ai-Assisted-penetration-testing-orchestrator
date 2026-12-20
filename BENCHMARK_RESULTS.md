# 📊 Benchmark Evaluation Results & Honest Limitations

**AI-Assisted Penetration Testing Orchestrator**  
**Author**: Harshit Nigam  
**Last Verified Suite**: `66/66` pytest tests passing (including Safe vs. Deep vs. Autonomous Intensive 3rd-mode, differential cross-verifier, attack-chain correlation, constrained LLM planner ordering, and ledger verification tests)

> [!IMPORTANT]
> **Real-World Accuracy Status**: **Not yet measured on external live production targets or third-party bug-bounty benchmarks.**  
> All metrics below come from **controlled local test harnesses** (`httpx.ASGITransport` / synthetic JSON responses). Do **not** interpret controlled 100% scores as proof of 0% false positives or 0% false negatives against real-world web applications.

---

## 1. End-to-End Pipeline Benchmark (`benchmark/evaluate_pipeline.py`)

Runs the **complete 5-wave `VAPTOrchestrator`** (Recon → Surface Mapper → STRIDE Threat Model → all 4 specialist agents → full-body SHA-256 Evidence Vault → Quality Gate → CVSS → Reporter) against a controlled 22-case FastAPI app in **two explicit modes**:

1. **`heuristic`** (`heuristic_rules`): default deterministic signature & differential oracle.
2. **`mock-llm`** (`simulated_llm_http_transport`): routes through the **real** `AIBrain` OpenAI-compatible HTTP client, **sensitive-data redaction engine**, JSON parser, and deterministic guardrails using an in-process mock HTTP server. *(This verifies the LLM integration & redaction pipeline, NOT live cloud model quality.)*
3. **`live-llm`** (opt-in via `python benchmark/evaluate_pipeline.py --mode live-llm`): runs against your configured `VAPT_AI_PROVIDER` + API credentials.

### Measured Results (22-Case Controlled App)

| Mode | TP | TN | FP | FN | Precision | Recall | F1 | Redactions Applied |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`heuristic`** | `11/11` | `11/11` | `0` | `0` | `100.0%` | `100.0%` | `1.000` | `0` |
| **`mock-llm`** *(simulated HTTP transport)* | `11/11` | `11/11` | `0` | `0` | `100.0%` | `100.0%` | `1.000` | `12` |

### What Changed from Benchmark v1 → v2
- **`E2E-POS-03` (`/api/sqli-blind`)**: upgraded from an inert stub (`return matched: False`) to a real boolean-differential blind SQLi endpoint, and implemented a real **4-request stability-checked boolean-differential oracle** (`baseline == false`, `true1 == true2`, `true1 != false`) in `agents/web_vuln_agent.py` + `core/quality_gate.py`.
- **`E2E-POS-11` (`/api/order/checkout-logic`)**: previously returned the same static string for every `id` (not exploitable as written). Updated to expose foreign customer order records (`order_id`, `email`, `billing_address`) so `AuthSecAgent` verifies IDOR genuinely.

---

## 2. Legacy 30-Case Unit Corpus (`benchmark/evaluate_benchmark.py`)

Delegates SQLi, XSS, SSRF, and access-control cases directly to `AIBrain` plus category checks for CORS, path traversal, AI traps, and static assets (`benchmark/test_corpus.json`).

- **TP**: `15/15` | **TN**: `15/15` | **FP**: `0` | **FN**: `0`
- **Limitation**: Static unit-level JSON corpus only; does not test crawling, HTTP transport, or multi-step flows.

---

## 3. Known Out-of-Scope Vectors & Limitations

1. **No Live Cloud Model Quality Benchmark**: `mock-llm` validates transport, redaction, parsing, and guardrails; live OpenAI/Anthropic/Gemini/Ollama accuracy depends on the selected model and is not measured in CI.
2. **No Time-Based Blind SQLi or OOB DNS/HTTP Callbacks**: Asynchronous blind vulnerabilities requiring sleep timing or external callback servers (e.g., Interactsh) remain out of scope.
3. **No Authenticated Multi-Step Browser Workflows / Race Conditions**: Does not drive headless browsers, OAuth login flows, CSRF token chains, or concurrent state-machine race tests.
4. **OpenAPI Parsing Coverage Limits**: `/openapi.json`, `/api/v1/openapi.json`, and `/swagger.json` are parsed including OpenAPI 3 `requestBody` JSON properties (`$ref`), though deeply nested objects and complex auth-scheme tokens still require manual configuration.
5. **TLS Verification Disabled by Default**: HTTP clients currently use `verify=False` for self-signed lab targets.
6. **Evidence Vault Is In-Memory**: Full 64-char SHA-256 over the **entire untruncated response body** + canonical request metadata protects against runtime/display tampering; offline verification across archived JSON files would require a separately signed ledger.
