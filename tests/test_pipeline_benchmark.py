"""
Automated pytest runner for the real end-to-end pipeline benchmark.
Executes VAPTOrchestrator and all specialist agents against the controlled benchmark app.
"""

import pytest
from benchmark.evaluate_pipeline import run_pipeline_benchmark


@pytest.mark.anyio
async def test_end_to_end_pipeline_benchmark():
    report = await run_pipeline_benchmark(save_report=False)
    metrics = report["metrics"]
    meta = report["benchmark_metadata"]

    assert meta["evaluation_type"] == "end_to_end_controlled_pipeline"
    assert meta["real_world_accuracy_status"] == "not_measured_on_external_live_targets"
    assert metrics["total_cases"] == 22
    assert metrics["false_positives"] == 0
    assert metrics["true_positives"] >= 9
    # Two intentionally hard/out-of-scope cases (blind SQLi, multi-step logic IDOR) remain FN
    assert metrics["false_negatives"] == 2
