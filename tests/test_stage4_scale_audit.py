"""Stage 4 unit and integration tests for formal invariants, quantile dispersion, and 16-128 node scaling."""

from __future__ import annotations

import pytest

from mesh_iot_cryptoguard.blue_engine.security_audit import MeshSecurityProofAuditor
from mesh_iot_cryptoguard.models import MeshCipherId
from mesh_iot_cryptoguard.red_engine.scale_dispersion import MeshScaleDispersionAnalyzer


def test_formal_8_invariant_security_proof_audit() -> None:
    report = MeshSecurityProofAuditor.run_full_audit()
    assert report.total_invariants == 8
    assert report.passed_invariants == 8
    assert report.all_passed is True
    for res in report.results:
        assert res.passed is True, f"{res.invariant_id} failed: {res.detail}"
        assert res.trials_executed > 0


def test_quantile_variance_summary_math_and_dispersion() -> None:
    samples = [float(x) for x in range(10, 30)]  # 20 samples: 10..29
    summary = MeshScaleDispersionAnalyzer.summarize_latencies(samples, payload_bytes=1024)
    assert summary.sample_count == 20
    assert summary.mean_us == pytest.approx(19.5)
    assert summary.p50_us == pytest.approx(19.5)
    assert summary.iqr_us == pytest.approx(summary.p75_us - summary.p25_us)
    assert summary.ci95_low_us < summary.mean_us < summary.ci95_high_us
    assert summary.tail_amplification_ratio >= 1.0
    assert summary.mean_throughput_mib_s > 0.0

    cipher_stats = MeshScaleDispersionAnalyzer.run_cipher_quantile_sweep(
        payload_sizes=(64, 1024), trials=5, frames_per_trial=30
    )
    assert len(cipher_stats) == 3 * 2 * 3
    for stat in cipher_stats.values():
        assert stat.sample_count == 5
        assert stat.ci95_low_us <= stat.mean_us <= stat.ci95_high_us
        assert stat.p50_us > 0.0


@pytest.mark.parametrize("topology", ["grid_2d", "small_world", "random_geometric"])
def test_multi_topology_scale_sweep_16_to_128_nodes(topology: str) -> None:
    points = MeshScaleDispersionAnalyzer.run_multi_topology_scale_sweep(
        topologies=(topology,),
        node_counts=(16, 32, 64, 128),
        frames_per_config=40,
        replay_ratio=0.25,
        cipher_id=MeshCipherId.AES_256_GCM,
    )
    assert len(points) == 4
    expected_replays = int(40 * 0.25)
    for pt in points:
        assert pt.topology == topology
        assert pt.primary_hops >= 2
        assert pt.rerouted_hops >= 2
        assert pt.quarantined_relay is not None
        assert pt.pre_aead_replays_blocked == expected_replays
        assert pt.pdr_pct == pytest.approx(92.5)  # 37/40 delivered after 3 tampered frames quarantine relay
        assert pt.throughput_fps > 0.0
        assert pt.latency_summary.p50_us > 0.0


def test_concurrent_mesh_thread_safety_and_scaling() -> None:
    pts = MeshScaleDispersionAnalyzer.run_concurrent_mesh_thread_sweep(
        worker_counts=(1, 4),
        num_nodes=32,
        num_flows=8,
        frames_per_flow=30,
        replay_ratio=0.20,
        cipher_id=MeshCipherId.CHACHA20_POLY1305,
    )
    assert len(pts) == 2
    for pt in pts:
        assert pt.delivered == 8 * 30
        assert pt.pre_aead_blocked == 8 * int(30 * 0.20)
        assert pt.aggregate_fps > 0.0
        assert pt.latency_summary.p99_us >= pt.latency_summary.p50_us
