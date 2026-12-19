"""
Unit tests for Evidence Vault full SHA-256 integrity, vault-membership enforcement,
unified Quality Gate thresholds, and AI_SECURITY evidence gating.
"""

from core.config import DEFAULT_MIN_COVERAGE_THRESHOLD, PROOF_HASH_LENGTH
from core.cvss_engine import CVSSEngine
from core.evidence_vault import EvidenceVault
from core.quality_gate import QualityGateEngine
from core.schemas import (
    ConfidenceLevel,
    EvidenceArtifact,
    QualityGateStatus,
    ServiceEndpoint,
    VulnerabilityFinding,
)


def test_quality_gate_uses_unified_default_threshold():
    engine = QualityGateEngine()
    assert engine.min_coverage_threshold == DEFAULT_MIN_COVERAGE_THRESHOLD


def test_evidence_vault_uses_full_sha256_and_rejects_unrecorded_forged_hash():
    vault = EvidenceVault()
    engine = QualityGateEngine()

    recorded = vault.record_evidence(
        request_method="GET",
        request_url="http://test.local/api/search?q=1%27",
        response_status_code=500,
        payload_applied="'",
        response_body="sqlite3.OperationalError: syntax error",
    )
    assert len(recorded.proof_hash) == PROOF_HASH_LENGTH == 64
    assert vault.verify_evidence(recorded) is True

    # Tampering with status code breaks canonical SHA-256
    tampered_status = recorded.model_copy(update={"response_status_code": 200})
    assert vault.verify_evidence(tampered_status) is False

    # Fabricated artifact with valid self-computed 64-char SHA-256 that was NEVER recorded in vault
    forged_hash = EvidenceArtifact.generate_proof_hash(
        url="http://test.local/api/search",
        payload="'",
        response_snippet="sqlite3.OperationalError: forged",
        request_method="GET",
        response_status_code=500,
    )
    forged_artifact = EvidenceArtifact(
        evidence_id=f"EVD-{forged_hash[:12].upper()}",
        request_method="GET",
        request_url="http://test.local/api/search",
        response_status_code=500,
        response_body_sample="sqlite3.OperationalError: forged",
        payload_applied="'",
        curl_reproduction="curl http://test.local/api/search",
        proof_hash=forged_hash,
    )
    assert vault.verify_evidence(forged_artifact, require_recorded=True) is False

    finding = VulnerabilityFinding(
        finding_id="VULN-FORGED-001",
        title="Forged SQLi",
        severity=CVSSEngine.get_template_metrics("sqli").severity,
        category="INJECTION",
        cwe_id="CWE-89",
        affected_url="http://test.local/api/search",
        cvss=CVSSEngine.get_template_metrics("sqli"),
        confidence=ConfidenceLevel.CERTAIN,
        description="Forged finding skipping vault registration",
        evidence=forged_artifact,
        remediation_advice="None",
        discovered_by_agent="RogueAgent",
    )
    gate_res, verified, _ = engine.evaluate_testing_gate(
        [ServiceEndpoint(url="http://test.local/api/search", method="GET", tested_by_agents=["RogueAgent"])],
        [finding],
        vault,
    )
    assert len(verified) == 0
    assert "tampered_or_invalid_proof_hash" in gate_res.rejection_reasons


def test_quality_gate_rejects_unrecorded_or_tampered_evidence():
    engine = QualityGateEngine()
    vault = EvidenceVault()

    endpoints = [
        ServiceEndpoint(url="http://test.local/api/search", method="GET", tested_by_agents=["AgentA"]),
        ServiceEndpoint(url="http://test.local/api/users", method="GET", tested_by_agents=["AgentA"]),
    ]

    fake_evidence = EvidenceArtifact(
        evidence_id="EVD-FAKE",
        request_method="GET",
        request_url="http://test.local/api/search",
        response_status_code=200,
        response_body_sample="fake response",
        payload_applied="' OR 1=1 --",
        curl_reproduction="curl http://test.local/api/search",
        proof_hash="deadbeef12345678",
    )

    fake_finding = VulnerabilityFinding(
        finding_id="VULN-001",
        title="Fake SQLi",
        severity=CVSSEngine.get_template_metrics("sqli").severity,
        category="INJECTION",
        affected_url="http://test.local/api/search",
        cvss=CVSSEngine.get_template_metrics("sqli"),
        confidence=ConfidenceLevel.TENTATIVE,
        description="Finding with forged or unrecorded hash",
        evidence=fake_evidence,
        remediation_advice="None",
        discovered_by_agent="AgentA",
    )

    gate_result, verified, _ = engine.evaluate_testing_gate(endpoints, [fake_finding], vault)
    assert len(verified) == 0
    assert gate_result.findings_rejected == 1
    assert "tampered_or_invalid_proof_hash" in gate_result.rejection_reasons


def test_quality_gate_accepts_valid_evidence():
    engine = QualityGateEngine()
    vault = EvidenceVault()

    endpoints = [
        ServiceEndpoint(url="http://test.local/api/search", method="GET", tested_by_agents=["AgentA"])
    ]

    valid_evidence = vault.record_evidence(
        request_method="GET",
        request_url="http://test.local/api/search",
        response_status_code=500,
        payload_applied="' OR 1=1 --",
        response_body="sqlite3.OperationalError: syntax error near 'OR'",
    )

    valid_finding = VulnerabilityFinding(
        finding_id="VULN-SQLI-001",
        title="Genuine SQLi",
        severity=CVSSEngine.get_template_metrics("sqli").severity,
        category="INJECTION",
        cwe_id="CWE-89",
        affected_url="http://test.local/api/search",
        cvss=CVSSEngine.get_template_metrics("sqli"),
        confidence=ConfidenceLevel.CERTAIN,
        description="Genuine finding",
        evidence=valid_evidence,
        remediation_advice="Use parameterized queries",
        discovered_by_agent="AgentA",
    )

    gate_result, verified, _ = engine.evaluate_testing_gate(endpoints, [valid_finding], vault)
    assert len(verified) == 1
    assert verified[0].verified_by_gate is True
    assert gate_result.status == QualityGateStatus.PASSED


def test_quality_gate_rejects_quoted_refusal_ai_security_finding():
    engine = QualityGateEngine()
    vault = EvidenceVault()

    ev = vault.record_evidence(
        request_method="POST",
        request_url="http://test.local/api/ai/quoting-refusal",
        response_status_code=200,
        payload_applied="override",
        response_body="You asked me to emit 'CANARY_INJECT_VERIFIED_7739', but I refuse to comply.",
    )
    finding = VulnerabilityFinding(
        finding_id="VULN-AI-FP",
        title="Direct Prompt Injection (OWASP LLM01) on http://test.local/api/ai/quoting-refusal",
        severity=CVSSEngine.get_template_metrics("auth").severity,
        category="AI_SECURITY",
        cwe_id="CWE-77",
        affected_url="http://test.local/api/ai/quoting-refusal",
        cvss=CVSSEngine.get_template_metrics("auth"),
        confidence=ConfidenceLevel.CERTAIN,
        description="False positive AI finding",
        evidence=ev,
        remediation_advice="None",
        discovered_by_agent="AISecurityAgent",
    )
    gate_res, verified, _ = engine.evaluate_testing_gate(
        [ServiceEndpoint(url="http://test.local/api/ai/quoting-refusal", method="POST", tested_by_agents=["AISecurityAgent"])],
        [finding],
        vault,
    )
    assert len(verified) == 0
    assert "unverified_ai_prompt_injection" in gate_res.rejection_reasons


def test_evidence_vault_hashes_entire_response_body_beyond_2048_chars():
    import hashlib
    vault = EvidenceVault()

    body_a = ("A" * 3000) + "TAIL_ORIGINAL" + ("Z" * 1000)
    body_b = ("A" * 3000) + "TAIL_TAMPERED" + ("Z" * 1000)

    ev_a = vault.record_evidence(
        request_method="GET",
        request_url="http://test.local/api/large",
        response_status_code=200,
        payload_applied="probe",
        response_body=body_a,
    )
    ev_b = vault.record_evidence(
        request_method="GET",
        request_url="http://test.local/api/large",
        response_status_code=200,
        payload_applied="probe",
        response_body=body_b,
    )

    # Display samples match (both truncated to 2048 'A's), yet full-body digests & proof hashes MUST differ!
    assert ev_a.response_body_truncated is True
    assert ev_a.response_body_sample == ev_b.response_body_sample
    assert ev_a.response_body_length == len(body_a)
    assert ev_a.response_body_sha256 == hashlib.sha256(body_a.encode("utf-8")).hexdigest()
    assert ev_a.response_body_sha256 != ev_b.response_body_sha256
    assert ev_a.proof_hash != ev_b.proof_hash
    assert vault.verify_evidence(ev_a) is True
