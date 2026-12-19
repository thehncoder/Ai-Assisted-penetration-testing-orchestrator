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
