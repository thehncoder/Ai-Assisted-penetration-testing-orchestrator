"""
Evidence Vault for Multi-Agent Penetration Testing.
Cryptographically records, hashes (full 256-bit SHA-256), and verifies vault membership
and canonical field integrity of raw HTTP wire artifacts.
"""

import hmac
from datetime import datetime, timezone
from typing import Dict, List, Optional
from core.config import EVIDENCE_RESPONSE_SAMPLE_MAX_CHARS, PROOF_HASH_LENGTH
from core.schemas import EvidenceArtifact


class EvidenceVault:
    """Tamper-evident in-memory store for attack payloads and HTTP wire responses."""

    def __init__(self):
        self._vault: Dict[str, EvidenceArtifact] = {}

    def record_evidence(
        self,
        request_method: str,
        request_url: str,
        response_status_code: int,
        payload_applied: str,
        response_body: str,
        request_headers: Optional[Dict[str, str]] = None,
        response_headers: Optional[Dict[str, str]] = None,
        request_body: Optional[str] = None,
    ) -> EvidenceArtifact:
        """Records an HTTP attack proof, computes a full SHA-256 digest, and builds a curl command."""
        request_headers = dict(request_headers or {})
        response_headers = dict(response_headers or {})
        method = request_method.upper()

        sample = response_body.strip()[:EVIDENCE_RESPONSE_SAMPLE_MAX_CHARS]
        proof_hash = EvidenceArtifact.generate_proof_hash(
            url=request_url,
            payload=payload_applied,
            response_snippet=sample,
            request_method=method,
            response_status_code=response_status_code,
            request_headers=request_headers,
            request_body=request_body,
        )
        evidence_id = f"EVD-{proof_hash[:12].upper()}"

        # Construct deterministic curl reproduction command
        curl_parts = [f"curl -s -i -X {method} '{request_url}'"]
        for k, v in request_headers.items():
            if k.lower() not in ["content-length", "host"]:
                safe_v = str(v).replace("'", "'\\''")
                curl_parts.append(f"-H '{k}: {safe_v}'")
        if request_body:
            safe_body = request_body.replace("'", "'\\''")
            curl_parts.append(f"--data '{safe_body}'")

        curl_cmd = " \\\n  ".join(curl_parts)

        artifact = EvidenceArtifact(
            evidence_id=evidence_id,
            timestamp=datetime.now(timezone.utc),
            request_method=method,
            request_url=request_url,
            request_headers=request_headers,
            request_body=request_body,
            response_status_code=response_status_code,
            response_headers=response_headers,
            response_body_sample=sample,
            payload_applied=payload_applied,
            curl_reproduction=curl_cmd,
            proof_hash=proof_hash,
        )

        # Store a detached copy so external mutation of the returned object cannot alter vault truth
        self._vault[evidence_id] = artifact.model_copy(deep=True)
        return artifact

    def get_evidence(self, evidence_id: str) -> Optional[EvidenceArtifact]:
        stored = self._vault.get(evidence_id)
        return stored.model_copy(deep=True) if stored else None

    def verify_evidence(self, evidence: EvidenceArtifact, require_recorded: bool = True) -> bool:
        """
        Validates cryptographic and vault-membership integrity of an EvidenceArtifact:
        1. Proof hash must be a full 64-char hex SHA-256 digest.
        2. Recomputed canonical hash must match evidence.proof_hash (constant-time compare).
        3. When require_recorded=True (default), the artifact must exist in self._vault and
           match the recorded immutable copy across all hashed fields.
        """
        if not evidence or not evidence.proof_hash or len(evidence.proof_hash) != PROOF_HASH_LENGTH:
            return False

        expected_hash = EvidenceArtifact.generate_proof_hash(
            url=evidence.request_url,
            payload=evidence.payload_applied,
            response_snippet=evidence.response_body_sample,
            request_method=evidence.request_method,
            response_status_code=evidence.response_status_code,
            request_headers=evidence.request_headers,
            request_body=evidence.request_body,
        )
        if not hmac.compare_digest(expected_hash, evidence.proof_hash):
            return False

        if require_recorded:
            recorded = self._vault.get(evidence.evidence_id)
            if recorded is None:
                return False
            if not hmac.compare_digest(recorded.proof_hash, evidence.proof_hash):
                return False
            if (
                recorded.request_method != evidence.request_method
                or recorded.request_url != evidence.request_url
                or recorded.response_status_code != evidence.response_status_code
                or (recorded.request_body or "") != (evidence.request_body or "")
                or recorded.payload_applied != evidence.payload_applied
                or recorded.response_body_sample != evidence.response_body_sample
                or dict(sorted(recorded.request_headers.items()))
                != dict(sorted(evidence.request_headers.items()))
            ):
                return False

        return True

    def list_all(self) -> List[EvidenceArtifact]:
        return [a.model_copy(deep=True) for a in self._vault.values()]
