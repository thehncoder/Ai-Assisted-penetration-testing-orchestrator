"""
Dual-Graph Tracker (Asset Graph + Exploration Graph) for Intensive / Autonomous Mode.
Clean original Python implementation inspired by graph-backed pentesting architectures:
  - Asset Graph: what is known to exist (hosts, endpoints, parameters, auth/API markers)
  - Exploration Graph: what intents ran, why they ran, outcomes, follow-ups, and evidence hashes
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class DualExplorationGraph:
    """Tracks linked Asset and Exploration graphs across a closed-loop assessment."""

    def __init__(self, target_url: str):
        self.target_url = target_url
        self.asset_nodes: Dict[str, Dict[str, Any]] = {}
        self.exploration_steps: List[Dict[str, Any]] = []
        self._step_counter = 0

    def upsert_asset(
        self,
        node_id: str,
        asset_type: str,
        label: str,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        existing = self.asset_nodes.get(node_id)
        if existing:
            if metadata:
                existing["metadata"].update(metadata)
            return
        self.asset_nodes[node_id] = {
            "id": node_id,
            "type": asset_type,
            "label": label,
            "metadata": dict(metadata or {}),
            "discovered_at": datetime.now(timezone.utc).isoformat(),
        }

    def record_step(
        self,
        round_num: int,
        agent: str,
        intent: str,
        target_asset_id: str,
        reason: str,
        outcome: str,
        parent_step_id: Optional[str] = None,
        findings_count: int = 0,
        evidence_hashes: Optional[List[str]] = None,
    ) -> str:
        self._step_counter += 1
        step_id = f"STEP-{self._step_counter:04d}"
        self.exploration_steps.append({
            "step_id": step_id,
            "round": round_num,
            "agent": agent,
            "intent": intent,
            "target_asset_id": target_asset_id,
            "parent_step_id": parent_step_id,
            "reason": reason,
            "outcome": outcome,
            "findings_count": findings_count,
            "evidence_hashes": list(evidence_hashes or []),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        return step_id

    def summary(self) -> Dict[str, Any]:
        rounds = max((s["round"] for s in self.exploration_steps), default=0)
        return {
            "target_url": self.target_url,
            "asset_nodes_count": len(self.asset_nodes),
            "exploration_steps_count": len(self.exploration_steps),
            "planner_rounds_executed": rounds,
            "follow_up_steps_spawned": sum(1 for s in self.exploration_steps if s["parent_step_id"] is not None),
            "asset_nodes": list(self.asset_nodes.values()),
            "exploration_steps": self.exploration_steps,
        }
