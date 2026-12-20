"""
Autonomous Closed-Loop Planner for Intensive Mode (3rd Mode).
Reads the live Asset Graph, Exploration Graph, newly discovered endpoints,
and intermediate findings to emit prioritized, deduplicated, reason-tagged Intents.
Converges automatically when a round produces zero new assets and zero new intents.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from core.schemas import ServiceEndpoint, VulnerabilityFinding


@dataclass
class PlannerIntent:
    """Single prioritized work unit dispatched by the AutonomousPlanner."""
    priority: int  # Lower number = higher priority (1 = critical clue)
    agent: str
    intent_type: str
    reason: str
    endpoints: List[ServiceEndpoint] = field(default_factory=list)
    parent_step_id: Optional[str] = None
    fingerprint: str = ""

    def __post_init__(self):
        if not self.fingerprint:
            urls = ",".join(sorted(ep.url for ep in self.endpoints))
            self.fingerprint = f"{self.agent}::{self.intent_type}::{urls}"


class AutonomousPlanner:
    """Stateful multi-round planner implementing clue-driven follow-up dispatch."""

    def __init__(self, max_rounds: int = 5):
        self.max_rounds = max(1, max_rounds)
        self.dispatched_fingerprints: Set[str] = set()
        self.tested_endpoint_urls: Set[str] = set()

    def mark_endpoints_tested(self, endpoints: List[ServiceEndpoint]):
        for ep in endpoints:
            self.tested_endpoint_urls.add(f"{ep.method.upper()}:{ep.url}")

    def plan_next_intents(
        self,
        round_num: int,
        mapped_endpoints: List[ServiceEndpoint],
        raw_findings: List[VulnerabilityFinding],
        newly_discovered_endpoints: List[ServiceEndpoint],
        root_step_id: Optional[str] = None,
    ) -> List[PlannerIntent]:
        """Generates prioritized, non-duplicate follow-up intents for the next round."""
        if round_num > self.max_rounds:
            return []

        candidates: List[PlannerIntent] = []

        # Priority 1: Newly discovered routes (from robots.txt, sitemap, OIDC, actuator, JS)
        unseen_new = [
            ep for ep in newly_discovered_endpoints
            if f"{ep.method.upper()}:{ep.url}" not in self.tested_endpoint_urls
            and ep.surface_category != "STATIC"
        ]
        if unseen_new:
            for ag_name, intent_tag in (
                ("WebVulnAgent", "expand_new_assets_web"),
                ("AuthSecAgent", "expand_new_assets_auth"),
                ("NetworkInfraAgent", "expand_new_assets_infra"),
            ):
                candidates.append(PlannerIntent(
                    priority=1,
                    agent=ag_name,
                    intent_type=intent_tag,
                    reason=f"Newly harvested {len(unseen_new)} hidden endpoint(s) from autonomous recon",
                    endpoints=list(unseen_new),
                    parent_step_id=root_step_id,
                ))
            ai_new = [
                ep for ep in unseen_new
                if any(k in ep.url.lower() for k in ("chat", "/ai", "llm", "completion", "mcp", "prompt", "agent"))
            ]
            if ai_new:
                candidates.append(PlannerIntent(
                    priority=1,
                    agent="AISecurityAgent",
                    intent_type="expand_new_ai_endpoints",
                    reason=f"Newly discovered {len(ai_new)} AI/LLM/MCP endpoint(s)",
                    endpoints=ai_new,
                    parent_step_id=root_step_id,
                ))

        # Priority 2: Auth / Admin / 401-403 routes for deeper verb/path bypass follow-up
        auth_targets = [
            ep for ep in mapped_endpoints
            if ep.auth_required or ep.surface_category in ("AUTH", "ADMIN")
        ]
        if auth_targets:
            candidates.append(PlannerIntent(
                priority=2,
                agent="AuthSecAgent",
                intent_type="clue_driven_auth_escalation",
                reason=f"Deep verb/proxy/path-normalization follow-up on {len(auth_targets)} auth/admin route(s)",
                endpoints=auth_targets,
                parent_step_id=root_step_id,
            ))

        # Priority 3: Endpoints that already leaked errors, injections, or sensitive data
        clue_urls = {
            f.affected_url for f in raw_findings
            if f.category in ("INJECTION", "INFO_DISCLOSURE", "SENSITIVE_FILE", "SSTI", "COMMAND_INJECTION")
        }
        inject_targets = [ep for ep in mapped_endpoints if ep.url in clue_urls]
        if inject_targets:
            candidates.append(PlannerIntent(
                priority=3,
                agent="WebVulnAgent",
                intent_type="clue_driven_injection_deepen",
                reason=f"Targeted multi-vector confirmation on {len(inject_targets)} high-signal route(s)",
                endpoints=inject_targets,
                parent_step_id=root_step_id,
            ))

        # Priority 4: Autonomous verifier deep checks (GraphQL, OIDC, Cache-Control, nested AI messages, sub-route verbs)
        if mapped_endpoints:
            candidates.append(PlannerIntent(
                priority=4,
                agent="AutonomousVerifierAgent",
                intent_type="deep_protocol_and_api_verification",
                reason=f"Deep API/OIDC/GraphQL/Cache-Control/nested-LLM audit across {len(mapped_endpoints)} endpoints",
                endpoints=list(mapped_endpoints),
                parent_step_id=root_step_id,
            ))

        # Deduplicate strictly and sort by priority
        selected: List[PlannerIntent] = []
        for intent in sorted(candidates, key=lambda i: i.priority):
            if intent.fingerprint in self.dispatched_fingerprints:
                continue
            self.dispatched_fingerprints.add(intent.fingerprint)
            selected.append(intent)

        return selected
