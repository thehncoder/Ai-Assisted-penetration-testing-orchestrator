"""
Centralized configuration and single source of truth for thresholds and defaults
across the AI-Assisted Penetration Testing Orchestrator.
"""

# Quality Gate Coverage Thresholds (percentage)
DEFAULT_MIN_COVERAGE_THRESHOLD: float = 80.0
WARNING_MIN_COVERAGE_THRESHOLD: float = 60.0

# Evidence Vault Settings
EVIDENCE_RESPONSE_SAMPLE_MAX_CHARS: int = 2048
EVIDENCE_MIN_RESPONSE_SAMPLE_CHARS: int = 5
# Full SHA-256 hex digest length (256 bits)
PROOF_HASH_LENGTH: int = 64

# LLM Brain Defaults
DEFAULT_LLM_TIMEOUT_SECONDS: float = 20.0
DEFAULT_LLM_MODELS = {
    "openai": "gpt-4o-mini",
    "openai-compatible": "gpt-4o-mini",
    "ollama": "llama3.2",
    "anthropic": "claude-3-5-sonnet-latest",
    "gemini": "gemini-2.0-flash",
}
DEFAULT_LLM_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "openai-compatible": "https://api.openai.com/v1",
    "ollama": "http://127.0.0.1:11434/v1",
    "anthropic": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com",
}

# Scan Profile Settings (safe | deep | intensive)
SCAN_PROFILES = {
    "safe": {
        "name": "safe",
        "label": "Safe / Normal",
        "max_crawl_urls": 50,
        "max_js_bundles": 12,
        "max_params": 10,
        "semaphore_limit": 10,
        "probe_timeout": 3.0,
        "max_depth_cap": 4,
        "max_requests_budget": 1000,
        "max_planner_rounds": 1,
        "enable_exploration_graph": False,
        "enable_sqlite_ledger": False,
    },
    "deep": {
        "name": "deep",
        "label": "Deep / Aggressive",
        "max_crawl_urls": 150,
        "max_js_bundles": 40,
        "max_params": 25,
        "semaphore_limit": 20,
        "probe_timeout": 5.0,
        "max_depth_cap": 6,
        "max_requests_budget": 3000,
        "max_planner_rounds": 1,
        "enable_exploration_graph": False,
        "enable_sqlite_ledger": False,
    },
    "intensive": {
        "name": "intensive",
        "label": "Intensive / Autonomous (3rd Mode)",
        "max_crawl_urls": 300,
        "max_js_bundles": 80,
        "max_params": 50,
        "semaphore_limit": 30,
        "probe_timeout": 6.0,
        "max_depth_cap": 8,
        "max_requests_budget": 10000,
        "max_planner_rounds": 5,
        "enable_exploration_graph": True,
        "enable_sqlite_ledger": True,
    },
}


def get_scan_profile(safe_mode: bool = True, scan_mode: str = "") -> dict:
    mode = (scan_mode or "").strip().lower()
    if mode in SCAN_PROFILES:
        return dict(SCAN_PROFILES[mode])
    return dict(SCAN_PROFILES["safe" if safe_mode else "deep"])
