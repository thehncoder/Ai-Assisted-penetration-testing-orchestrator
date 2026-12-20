"""
Autonomous Differential Cross-Verifier (Intensive 3rd Mode).
Re-checks candidate findings against a benign baseline control request BEFORE
they enter the final Quality Gate so false positives (such as pages that always
return a 500 DB-like string or echo arbitrary file names) are suppressed automatically.
"""

from typing import Any, Dict, List, Optional, Tuple
import httpx

from agents.base_agent import BaseAgent
from core.evidence_vault import EvidenceVault
from core.llm_brain import AIBrain
from core.schemas import ConfidenceLevel, TargetScope, VulnerabilityFinding


class DifferentialCrossVerifier(BaseAgent):
    """Performs benign-baseline control rechecks to suppress non-reproducible/static false positives."""

    def __init__(
        self,
        scope: TargetScope,
        vault: EvidenceVault,
        brain: AIBrain,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        governor: Optional[Any] = None,
    ):
        super().__init__("DifferentialCrossVerifier", scope, vault, brain, transport=transport, governor=governor)

    async def execute(self, endpoints) -> List[VulnerabilityFinding]:
        return []

    async def verify_candidates(
        self, candidates: List[VulnerabilityFinding]
    ) -> Tuple[List[VulnerabilityFinding], Dict[str, Any]]:
        """
        Cross-checks high-impact candidates against benign baseline controls.
        Returns (kept_findings, stats_dict).
        """
        kept: List[VulnerabilityFinding] = []
        suppressed: List[Dict[str, str]] = []
        confirmed = 0
        passed_unchecked = 0

        async with self.get_client(timeout=4.0) as client:
            for f in candidates:
                cat = (f.category or "").upper()
                param = f.affected_parameter

                # 1. SQLi error-based differential check (skip blind boolean SQLi which already did 4-probe diff)
                if cat == "INJECTION" and f.cwe_id == "CWE-89" and param and not param.startswith("Header:") and "blind" not in f.title.lower():
                    b_res = await self._send_request(
                        client,
                        f.http_method,
                        f.affected_url,
                        params={param: "vapt_clean_control_123"} if f.http_method == "GET" else None,
                        data={param: "vapt_clean_control_123"} if f.http_method == "POST" else None,
                        timeout=3.5,
                    )
                    if b_res is not None:
                        bl = b_res.text.lower()
                        db_err_sigs = (
                            "sqlite3.operationalerror", "sqlite3.databaseerror",
                            "you have an error in your sql syntax", "psycopg2.operationalerror",
                            "syntax error at or near", "ora-00933", "sqlgrammarexception",
                        )
                        if any(sig in bl for sig in db_err_sigs):
                            suppressed.append({
                                "finding_id": f.finding_id,
                                "title": f.title,
                                "reason": "baseline_control_already_returned_db_error",
                            })
                            continue
                        confirmed += 1
                        if f.confidence == ConfidenceLevel.FIRM:
                            f.confidence = ConfidenceLevel.CERTAIN
                    kept.append(f)
                    continue

                # 2. Path traversal control check: nonexistent random filename must NOT also leak root:x:0:0:
                if cat == "SENSITIVE_DATA_EXPOSURE" and f.cwe_id == "CWE-22" and param:
                    b_res = await self._send_request(
                        client,
                        f.http_method,
                        f.affected_url,
                        params={param: "vapt_nonexistent_file_98231.txt"},
                        timeout=3.5,
                    )
                    if b_res is not None and ("root:x:0:0:" in b_res.text or "[extensions]" in b_res.text.lower()):
                        suppressed.append({
                            "finding_id": f.finding_id,
                            "title": f.title,
                            "reason": "baseline_nonexistent_file_returned_identical_signature",
                        })
                        continue
                    if b_res is not None:
                        confirmed += 1
                    kept.append(f)
                    continue

                # 3. Sensitive file check: random sibling path must NOT return the exact same body
                if cat == "SENSITIVE_FILE" and f.http_method == "GET" and f.affected_url.count("/") >= 3:
                    parent = f.affected_url.rsplit("/", 1)[0]
                    canary_url = f"{parent}/_vapt_control_missing_7419.conf"
                    b_res = await self._send_request(client, "GET", canary_url, timeout=3.5, follow_redirects=False)
                    if b_res is not None and b_res.status_code == 200 and b_res.text.strip() == f.evidence.response_body_sample.strip():
                        suppressed.append({
                            "finding_id": f.finding_id,
                            "title": f.title,
                            "reason": "sibling_control_path_returned_identical_body",
                        })
                        continue
                    if b_res is not None:
                        confirmed += 1
                    kept.append(f)
                    continue

                passed_unchecked += 1
                kept.append(f)

        stats = {
            "candidates_reviewed": len(candidates),
            "differentially_confirmed": confirmed,
            "suppressed_false_positives": len(suppressed),
            "passed_without_recheck": passed_unchecked,
            "suppressed_details": suppressed,
        }
        return kept, stats
