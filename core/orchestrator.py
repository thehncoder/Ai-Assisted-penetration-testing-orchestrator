"""
Gated Wave Pipeline Orchestrator for Multi-Agent AI Penetration Testing.
Coordinates parallel specialist agents, enforces quality gates, manages re-dispatching
for under-tested attack surfaces, and synthesizes final CVSS-scored deliverables.
"""

import asyncio
import time
from typing import Callable, List, Optional, Dict, Any
from core.schemas import (
    TargetScope,
    ReconData,
    ServiceEndpoint,
    VulnerabilityFinding,
    QualityGateResult,
    AssessmentReport,
    QualityGateStatus
)
from pathlib import Path
from core.attack_chains import correlate_attack_chains
from core.autonomous_triage import DifferentialCrossVerifier
from core.config import DEFAULT_MIN_COVERAGE_THRESHOLD, get_scan_profile
from core.evidence_vault import EvidenceVault
from core.exploration_graph import DualExplorationGraph
from core.governor import RequestGovernor
from core.llm_brain import AIBrain
from core.persistence import AuditLedger
from core.planner import AutonomousPlanner
from core.quality_gate import QualityGateEngine
from core.threat_model import ThreatModelingEngine
from agents.recon_agent import ReconAgent
from agents.surface_mapper_agent import SurfaceMapperAgent
from agents.web_vuln_agent import WebVulnAgent
from agents.auth_sec_agent import AuthSecAgent
from agents.network_infra_agent import NetworkInfraAgent
from agents.ai_sec_agent import AISecurityAgent
from agents.autonomous_recon import AutonomousReconHarvester
from agents.autonomous_verifier import AutonomousVerifierAgent
from agents.reporter_agent import ReporterAgent


class VAPTOrchestrator:
    """Master orchestrator executing the 5-Wave autonomous penetration testing pipeline."""

    def __init__(
        self,
        scope: TargetScope,
        event_callback: Optional[Callable[[str, str, Dict[str, Any]], None]] = None,
        transport: Optional[Any] = None,
        brain: Optional[AIBrain] = None,
        min_coverage_threshold: float = DEFAULT_MIN_COVERAGE_THRESHOLD,
        report_output_dir: str = "reports",
    ):
        self.scope = scope
        self.event_callback = event_callback or (lambda wave, msg, data: None)
        self.transport = transport
        self.vault = EvidenceVault()
        self.brain = brain or AIBrain()
        self.quality_gate_engine = QualityGateEngine(min_coverage_threshold=min_coverage_threshold)
        self.threat_modeling_engine = ThreatModelingEngine()
        self.report_output_dir = report_output_dir

        self.profile = get_scan_profile(scope.safe_mode, scope.scan_mode)
        self.governor: Optional[RequestGovernor] = None
        if self.profile["enable_exploration_graph"] or scope.max_requests_budget or scope.requests_per_second:
            self.governor = RequestGovernor(
                max_requests=scope.max_requests_budget or self.profile["max_requests_budget"],
                requests_per_second=scope.requests_per_second,
            )
        self.exploration_graph: Optional[DualExplorationGraph] = (
            DualExplorationGraph(scope.target_url) if self.profile["enable_exploration_graph"] else None
        )
        self.ledger: Optional[AuditLedger] = (
            AuditLedger(str(Path(report_output_dir) / "vapt_ledger.sqlite3"))
            if self.profile["enable_sqlite_ledger"]
            else None
        )

        # Pipeline state
        self.recon_data: Optional[ReconData] = None
        self.mapped_endpoints: List[ServiceEndpoint] = []
        self.threat_model = None
        self.raw_findings: List[VulnerabilityFinding] = []
        self.verified_findings: List[VulnerabilityFinding] = []
        self.quality_gates: List[QualityGateResult] = []
        self.final_report: Optional[AssessmentReport] = None

    def _emit(self, wave: str, message: str, data: Optional[Dict[str, Any]] = None):
        """Emits real-time telemetry to CLI or UI listeners."""
        self.event_callback(wave, message, data or {})

    async def run(self) -> AssessmentReport:
        start_time = time.time()
        profile_label = self.profile["label"].upper()
        self._emit("SYSTEM", f"Initializing VAPT Pipeline [{profile_label}] for {self.scope.target_url}", {
            "target": self.scope.target_url,
            "safe_mode": self.scope.safe_mode,
            "scan_mode": self.scope.scan_mode,
            "scan_profile": self.profile["name"],
        })

        # =========================================================================
        # WAVE 1: SURFACE RECONNAISSANCE & DISCOVERY
        # =========================================================================
        self._emit("PROGRESS", "Phase 1/5 (20%) | Est. Total Duration: ~15-45s (Target Discovery)", {"phase": 1, "pct": 20})
        self._emit("WAVE 1", "Starting host, port, and technology reconnaissance...", {})
        recon_agent = ReconAgent(self.scope, self.vault, self.brain, transport=self.transport)
        self.recon_data = await recon_agent.execute()

        # Gate 1 Evaluation
        gate1 = self.quality_gate_engine.evaluate_recon_gate(self.recon_data)
        self.quality_gates.append(gate1)
        self._emit("GATE 1", f"Recon Gate: {gate1.status.value}", {
            "open_ports": len(self.recon_data.open_ports),
            "seed_endpoints": len(self.recon_data.endpoints)
        })

        if gate1.status == QualityGateStatus.FAILED:
            self._emit("ERROR", "Reconnaissance failed quality gate. Terminating run.", {})
            raise RuntimeError("Pipeline halted at Wave 1 Quality Gate: Target unreachable or blocked.")

        # =========================================================================
        # WAVE 2: ATTACK SURFACE & ROUTE MAPPING
        # =========================================================================
        self._emit("WAVE 2", "Mapping attack surfaces, parameter mining, and API endpoints...", {})
        surface_agent = SurfaceMapperAgent(self.scope, self.vault, self.brain, transport=self.transport)
        self.mapped_endpoints = await surface_agent.execute(self.recon_data.endpoints)
        est_sec = 1 if self.transport else max(5, int(len(self.mapped_endpoints) * 1.5 / max(1, self.scope.concurrency_limit)))
        self._emit("PROGRESS", f"Phase 2/5 (40%) | Mapped {len(self.mapped_endpoints)} surfaces | Est. Remaining: ~{est_sec}s", {"phase": 2, "pct": 40, "eta_sec": est_sec})
        self._emit("WAVE 2", f"Attack surface mapped: {len(self.mapped_endpoints)} unique endpoints identified", {
            "total_surfaces": len(self.mapped_endpoints),
            "categories": {
                "AUTH": sum(1 for e in self.mapped_endpoints if e.surface_category == "AUTH"),
                "ADMIN": sum(1 for e in self.mapped_endpoints if e.surface_category == "ADMIN"),
                "DATA": sum(1 for e in self.mapped_endpoints if e.surface_category == "DATA"),
                "API": sum(1 for e in self.mapped_endpoints if e.surface_category == "API"),
                "GENERAL": sum(1 for e in self.mapped_endpoints if e.surface_category == "GENERAL")
            }
        })

        # STRIDE Threat Modeling Analysis
        self._emit("THREAT MODEL", "Executing STRIDE architectural threat modeling...", {})
        self.threat_model = self.threat_modeling_engine.generate_threat_model(self.recon_data, self.mapped_endpoints)
        self._emit("THREAT MODEL", f"STRIDE model completed: {self.threat_model.total_threats} threats identified across attack surfaces", {
            "total_threats": self.threat_model.total_threats,
            "threats_by_category": self.threat_model.threats_by_category
        })

        # =========================================================================
        # WAVE 3: PARALLEL SPECIALIST AGENTS EXECUTION (+ CLOSED-LOOP IN INTENSIVE MODE)
        # =========================================================================
        rem_sec = 1 if self.transport else max(3, int(est_sec * 0.6))
        self._emit("PROGRESS", f"Phase 3/5 (65%) | Probing attack vectors in parallel | Est. Remaining: ~{rem_sec}s", {"phase": 3, "pct": 65, "eta_sec": rem_sec})
        self._emit("WAVE 3", "Deploying specialist agents concurrently across attack surface...", {})
        web_agent = WebVulnAgent(self.scope, self.vault, self.brain, transport=self.transport)
        auth_agent = AuthSecAgent(self.scope, self.vault, self.brain, transport=self.transport)
        net_agent = NetworkInfraAgent(self.scope, self.vault, self.brain, transport=self.transport)
        ai_agent = AISecurityAgent(self.scope, self.vault, self.brain, transport=self.transport)
        if self.governor is not None:
            for ag in (web_agent, auth_agent, net_agent, ai_agent):
                ag.governor = self.governor

        # Populate Asset Graph in Intensive Mode
        if self.exploration_graph is not None:
            self.exploration_graph.upsert_asset(
                node_id=f"host:{self.recon_data.target_domain}",
                asset_type="host",
                label=self.recon_data.target_domain,
                metadata={"waf": self.recon_data.waf_detected, "technologies": self.recon_data.technologies},
            )
            for ep in self.mapped_endpoints:
                self.exploration_graph.upsert_asset(
                    node_id=f"ep:{ep.method}:{ep.url}",
                    asset_type="endpoint",
                    label=f"{ep.method} {ep.url}",
                    metadata={"category": ep.surface_category, "params": ep.parameters, "auth_required": ep.auth_required},
                )

        # Concurrently execute specialist agents (Round 1)
        agent_tasks = [
            web_agent.execute(self.mapped_endpoints),
            auth_agent.execute(self.mapped_endpoints),
            net_agent.execute(self.mapped_endpoints),
            ai_agent.execute(self.mapped_endpoints)
        ]

        results = await asyncio.gather(*agent_tasks, return_exceptions=True)

        root_step_id = None
        for agent_name, res in zip(("WebVulnAgent", "AuthSecAgent", "NetworkInfraAgent", "AISecurityAgent"), results):
            if isinstance(res, list):
                self.raw_findings.extend(res)
                if self.exploration_graph is not None:
                    sid = self.exploration_graph.record_step(
                        round_num=1,
                        agent=agent_name,
                        intent="initial_full_sweep",
                        target_asset_id=f"host:{self.recon_data.target_domain}",
                        reason=f"Round 1 sweep across {len(self.mapped_endpoints)} mapped endpoints",
                        outcome=f"{len(res)} candidate finding(s)",
                        findings_count=len(res),
                        evidence_hashes=[f.evidence.proof_hash for f in res if f.evidence],
                    )
                    if root_step_id is None:
                        root_step_id = sid
            elif isinstance(res, Exception):
                self._emit("WARN", f"Agent encountered execution exception: {str(res)}", {})

        # Intensive (3rd Mode): Autonomous Recon Harvesting + Closed-Loop Priority Planner
        if self.exploration_graph is not None and self.profile["max_planner_rounds"] > 1:
            harvester = AutonomousReconHarvester(
                self.scope, self.vault, self.brain, transport=self.transport, governor=self.governor
            )
            verifier = AutonomousVerifierAgent(
                self.scope, self.vault, self.brain, transport=self.transport, governor=self.governor
            )
            planner = AutonomousPlanner(max_rounds=self.profile["max_planner_rounds"])
            planner.mark_endpoints_tested(self.mapped_endpoints)

            self._emit("HARVEST", "Harvesting robots.txt, sitemap.xml, OIDC discovery, actuator mappings, and JS source maps...", {})
            newly_discovered, harvest_findings = await harvester.harvest(self.mapped_endpoints)
            self.raw_findings.extend(harvest_findings)
            for nep in newly_discovered:
                self.mapped_endpoints.append(nep)
                self.exploration_graph.upsert_asset(
                    node_id=f"ep:{nep.method}:{nep.url}",
                    asset_type="endpoint",
                    label=f"{nep.method} {nep.url}",
                    metadata={"category": nep.surface_category, "source": "autonomous_harvester"},
                )
            self.exploration_graph.record_step(
                round_num=1,
                agent="AutonomousReconHarvester",
                intent="harvest_hidden_manifests_and_routes",
                target_asset_id=f"host:{self.recon_data.target_domain}",
                reason="Mine robots.txt, sitemap.xml, OIDC, actuator/mappings, and JS source maps",
                outcome=f"{len(newly_discovered)} new endpoint(s), {len(harvest_findings)} finding(s)",
                parent_step_id=root_step_id,
                findings_count=len(harvest_findings),
                evidence_hashes=[f.evidence.proof_hash for f in harvest_findings if f.evidence],
            )

            agent_registry = {
                "WebVulnAgent": web_agent,
                "AuthSecAgent": auth_agent,
                "NetworkInfraAgent": net_agent,
                "AISecurityAgent": ai_agent,
                "AutonomousVerifierAgent": verifier,
            }

            pending_new_eps = newly_discovered
            for r_num in range(2, self.profile["max_planner_rounds"] + 1):
                if self.governor and self.governor.summary()["budget_exhausted"]:
                    self._emit("GOVERNOR", "Request budget reached; halting closed-loop planner.", self.governor.summary())
                    break

                intents = planner.plan_next_intents(
                    round_num=r_num,
                    mapped_endpoints=self.mapped_endpoints,
                    raw_findings=self.raw_findings,
                    newly_discovered_endpoints=pending_new_eps,
                    root_step_id=root_step_id,
                )
                pending_new_eps = []
                if not intents:
                    self._emit("PLANNER", f"Round {r_num}: Converged (0 new intents).", {})
                    break

                self._emit("PLANNER", f"Round {r_num}: Evaluating {len(intents)} prioritized intent(s)...", {})
                intents, llm_plan_meta = await planner.reprioritize_with_llm_async(intents, self.brain)
                if llm_plan_meta.get("llm_planned"):
                    self._emit("PLANNER", f"Round {r_num}: LLM re-prioritized intents ({llm_plan_meta.get('provider')})", llm_plan_meta)

                round_res = await asyncio.gather(
                    *(agent_registry[it.agent].execute(it.endpoints) for it in intents),
                    return_exceptions=True,
                )
                for intent, res in zip(intents, round_res):
                    planner.mark_endpoints_tested(intent.endpoints)
                    if isinstance(res, list):
                        self.raw_findings.extend(res)
                        self.exploration_graph.record_step(
                            round_num=r_num,
                            agent=intent.agent,
                            intent=intent.intent_type,
                            target_asset_id=f"host:{self.recon_data.target_domain}",
                            reason=f"[P{intent.priority}] {intent.reason}" + (" (LLM-ordered)" if llm_plan_meta.get("llm_planned") else ""),
                            outcome=f"{len(res)} candidate(s)",
                            parent_step_id=intent.parent_step_id,
                            findings_count=len(res),
                            evidence_hashes=[f.evidence.proof_hash for f in res if f.evidence],
                        )
                    elif isinstance(res, Exception):
                        self._emit("WARN", f"Planner intent '{intent.intent_type}' failed: {res}", {})

                # Recursive harvest check: if new findings revealed extra routes, feed back into Asset Graph
                if not (self.governor and self.governor.summary()["budget_exhausted"]):
                    re_new, re_findings = await harvester.harvest(self.mapped_endpoints)
                    if re_new:
                        self.raw_findings.extend(re_findings)
                        for nep in re_new:
                            self.mapped_endpoints.append(nep)
                            self.exploration_graph.upsert_asset(
                                node_id=f"ep:{nep.method}:{nep.url}",
                                asset_type="endpoint",
                                label=f"{nep.method} {nep.url}",
                                metadata={"category": nep.surface_category, "source": f"recursive_round_{r_num}"},
                            )
                        pending_new_eps = re_new
                        self.exploration_graph.record_step(
                            round_num=r_num,
                            agent="AutonomousReconHarvester",
                            intent="recursive_asset_expansion",
                            target_asset_id=f"host:{self.recon_data.target_domain}",
                            reason=f"Recursive discovery check after Round {r_num}",
                            outcome=f"{len(re_new)} new endpoint(s)",
                            parent_step_id=root_step_id,
                            findings_count=len(re_findings),
                        )

        self._emit("WAVE 3", f"Specialist testing complete. {len(self.raw_findings)} raw findings harvested.", {
            "raw_findings_count": len(self.raw_findings)
        })

        # Intensive (3rd Mode): Differential Cross-Verifier auto-suppresses baseline false positives
        triage_stats = None
        if self.exploration_graph is not None:
            cross_verifier = DifferentialCrossVerifier(
                self.scope, self.vault, self.brain, transport=self.transport, governor=self.governor
            )
            self.raw_findings, triage_stats = await cross_verifier.verify_candidates(self.raw_findings)
            if triage_stats["suppressed_false_positives"] > 0:
                self._emit(
                    "TRIAGE",
                    f"Differential Cross-Verifier suppressed {triage_stats['suppressed_false_positives']} baseline false positive(s).",
                    triage_stats,
                )
            self.exploration_graph.record_step(
                round_num=self.exploration_graph.summary()["planner_rounds_executed"] or 1,
                agent="DifferentialCrossVerifier",
                intent="baseline_differential_fp_suppression",
                target_asset_id=f"host:{self.recon_data.target_domain}",
                reason="Re-check SQLi, path traversal, and sensitive file candidates against benign controls",
                outcome=f"confirmed={triage_stats['differentially_confirmed']}, suppressed={triage_stats['suppressed_false_positives']}",
                parent_step_id=root_step_id,
            )

        # =========================================================================
        # WAVE 4: COVERAGE VERIFICATION & QUALITY GATE (WITH SELF-CORRECTION)
        # =========================================================================
        self._emit("PROGRESS", "Phase 4/5 (85%) | Quality gate coverage & evidence audit | Est. Remaining: ~2s", {"phase": 4, "pct": 85})
        self._emit("WAVE 4", "Auditing attack surface coverage and validating cryptographic evidence...", {})
        gate4, verified, under_tested = self.quality_gate_engine.evaluate_testing_gate(
            self.mapped_endpoints, self.raw_findings, self.vault
        )

        # Self-correction check: If under-tested surfaces exist, re-dispatch all specialist agents
        if under_tested:
            self._emit("WAVE 4", f"Quality gate flagged {len(under_tested)} under-tested surfaces. Initiating targeted re-dispatch pass...", {
                "under_tested": [ep.url for ep in under_tested]
            })
            retry_results = await asyncio.gather(
                web_agent.execute(under_tested),
                auth_agent.execute(under_tested),
                net_agent.execute(under_tested),
                ai_agent.execute(under_tested),
                return_exceptions=True,
            )
            for res in retry_results:
                if isinstance(res, list):
                    self.raw_findings.extend(res)
                elif isinstance(res, Exception):
                    self._emit("WARN", f"Re-dispatch exception: {str(res)}", {})

            # Re-evaluate Wave 4 gate after targeted pass
            gate4, verified, under_tested = self.quality_gate_engine.evaluate_testing_gate(
                self.mapped_endpoints, self.raw_findings, self.vault
            )

        self.verified_findings = verified
        self.quality_gates.append(gate4)
        self._emit("GATE 4", f"Testing Quality Gate: {gate4.status.value}", {
            "coverage_score": gate4.coverage_score,
            "verified_findings": len(self.verified_findings),
            "rejected_findings": gate4.findings_rejected
        })

        # =========================================================================
        # WAVE 5: CVSS SCORING & EXECUTIVE REPORT GENERATION
        # =========================================================================
        self._emit("WAVE 5", "Generating CVSS v3.1 scores, remediation roadmap, and multi-format reports...", {})
        exploration_summary = None
        if self.exploration_graph is not None:
            exploration_summary = self.exploration_graph.summary()
            exploration_summary["governor"] = self.governor.summary() if self.governor else None
            exploration_summary["ledger_path"] = str(self.ledger.db_path) if self.ledger else None
            exploration_summary["differential_triage"] = triage_stats
            exploration_summary["attack_chains"] = correlate_attack_chains(self.verified_findings)

        reporter = ReporterAgent(output_dir=self.report_output_dir)
        self.final_report = reporter.generate_report(
            scope=self.scope,
            recon=self.recon_data,
            quality_gates=self.quality_gates,
            findings=self.verified_findings,
            threat_model=self.threat_model,
            ai_runtime_summary=self.brain.get_status_summary(),
            exploration_summary=exploration_summary,
        )

        if self.ledger is not None:
            self.ledger.save_assessment(
                report_id=self.final_report.report_id,
                target_url=self.scope.target_url,
                scan_mode=self.scope.scan_mode,
                generated_at=self.final_report.generated_at.isoformat(),
                total_findings=len(self.verified_findings),
                coverage_rate=self.final_report.summary.coverage_rate,
                findings=self.verified_findings,
                ai_runtime_summary=self.final_report.ai_runtime_summary,
                exploration_summary=exploration_summary,
            )

        elapsed = round(time.time() - start_time, 2)
        self._emit("SUCCESS", f"VAPT Pipeline Complete in {elapsed}s. Report generated: {self.final_report.report_id}", {
            "report_id": self.final_report.report_id,
            "total_findings": len(self.verified_findings),
            "critical": self.final_report.summary.critical_count,
            "high": self.final_report.summary.high_count,
            "medium": self.final_report.summary.medium_count
        })

        return self.final_report
