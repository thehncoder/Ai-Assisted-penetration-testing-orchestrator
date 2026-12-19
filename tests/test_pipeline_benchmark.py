"""
Automated pytest runner for the real end-to-end pipeline benchmark.
Verifies both heuristic mode and simulated-LLM HTTP transport mode (with redaction).
"""

import pytest
from benchmark.evaluate_pipeline import run_pipeline_benchmark


@pytest.mark.anyio
async def test_end_to_end_pipeline_benchmark():
    report = await run_pipeline_benchmark(save_report=False, mode="heuristic", include_llm_mode=True)
    metrics = report["metrics"]
    meta = report["benchmark_metadata"]

    assert meta["evaluation_type"] == "end_to_end_controlled_pipeline"
    assert meta["real_world_accuracy_status"] == "not_measured_on_external_live_targets"
    assert metrics["total_cases"] == 22
    assert metrics["false_positives"] == 0
    assert metrics["false_negatives"] == 0
    assert metrics["true_positives"] == 11
    assert metrics["true_negatives"] == 11

    # Verify simulated-LLM HTTP transport mode was also evaluated with redaction active
    llm_eval = report.get("llm_mode_evaluation")
    assert llm_eval is not None
    assert llm_eval["transport_mode"] == "simulated_llm_http_transport"
    assert llm_eval["ai_runtime_summary"]["active_mode"] == "llm"
    assert llm_eval["ai_runtime_summary"]["llm_successes"] > 0
    assert llm_eval["ai_runtime_summary"]["redactions_applied"] > 0
    assert llm_eval["metrics"]["false_positives"] == 0
    assert llm_eval["metrics"]["false_negatives"] == 0
