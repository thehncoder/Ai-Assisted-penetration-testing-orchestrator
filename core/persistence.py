"""
Persistent SQLite Audit Ledger for Intensive / Autonomous Mode.
Stores scan metadata, Asset Graph nodes, Exploration Graph steps, findings, and
full-body SHA-256 evidence digests for offline inspection and integrity verification.
"""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class AuditLedger:
    """Lightweight SQLite persistence layer using Python stdlib sqlite3."""

    def __init__(self, db_path: str = "reports/vapt_ledger.sqlite3"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path))

    def _init_schema(self):
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    report_id TEXT PRIMARY KEY,
                    target_url TEXT NOT NULL,
                    scan_mode TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    total_findings INTEGER NOT NULL,
                    coverage_rate REAL NOT NULL,
                    ai_summary_json TEXT,
                    exploration_json TEXT
                );
                CREATE TABLE IF NOT EXISTS evidence_records (
                    evidence_id TEXT PRIMARY KEY,
                    report_id TEXT NOT NULL,
                    request_method TEXT NOT NULL,
                    request_url TEXT NOT NULL,
                    response_status_code INTEGER NOT NULL,
                    response_body_sha256 TEXT NOT NULL,
                    response_body_length INTEGER NOT NULL,
                    proof_hash TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    FOREIGN KEY (report_id) REFERENCES scans(report_id)
                );
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT NOT NULL,
                    report_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    cwe_id TEXT NOT NULL,
                    affected_url TEXT NOT NULL,
                    proof_hash TEXT NOT NULL,
                    PRIMARY KEY (report_id, finding_id),
                    FOREIGN KEY (report_id) REFERENCES scans(report_id)
                );
                """
            )

    def save_assessment(
        self,
        report_id: str,
        target_url: str,
        scan_mode: str,
        generated_at: str,
        total_findings: int,
        coverage_rate: float,
        findings: List[Any],
        ai_runtime_summary: Optional[Dict[str, Any]] = None,
        exploration_summary: Optional[Dict[str, Any]] = None,
    ):
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                (report_id, target_url, scan_mode, generated_at, total_findings, coverage_rate, ai_summary_json, exploration_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    target_url,
                    scan_mode,
                    generated_at,
                    total_findings,
                    coverage_rate,
                    json.dumps(ai_runtime_summary or {}),
                    json.dumps(exploration_summary or {}),
                ),
            )
            for f in findings:
                ev = f.evidence
                conn.execute(
                    """
                    INSERT OR REPLACE INTO evidence_records
                    (evidence_id, report_id, request_method, request_url, response_status_code,
                     response_body_sha256, response_body_length, proof_hash, recorded_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev.evidence_id,
                        report_id,
                        ev.request_method,
                        ev.request_url,
                        ev.response_status_code,
                        ev.response_body_sha256,
                        ev.response_body_length,
                        ev.proof_hash,
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO findings
                    (finding_id, report_id, title, severity, category, cwe_id, affected_url, proof_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f.finding_id,
                        report_id,
                        f.title,
                        f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                        f.category,
                        f.cwe_id,
                        f.affected_url,
                        ev.proof_hash,
                    ),
                )

    def verify_offline_proof_hash(self, report_id: str, finding_id: str, proof_hash: str) -> bool:
        """Verifies a saved finding's proof_hash against the persisted SQLite audit ledger."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT proof_hash FROM findings WHERE report_id = ? AND finding_id = ?",
                (report_id, finding_id),
            ).fetchone()
        return bool(row and row[0] == proof_hash)

    def list_scans(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT report_id, target_url, scan_mode, generated_at, total_findings, coverage_rate
                FROM scans ORDER BY generated_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "report_id": r[0],
                "target_url": r[1],
                "scan_mode": r[2],
                "generated_at": r[3],
                "total_findings": r[4],
                "coverage_rate": r[5],
            }
            for r in rows
        ]
