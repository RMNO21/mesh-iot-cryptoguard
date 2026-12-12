"""
Stage 4 Empirical Benchmarks:
  1. Multi-Trial Dual-Layer Cipher Quantile & 95% CI Sweep (64 B .. 4,096 B)
  2. Multi-Trial Epoch Key-Evolution & GroupRekey (N=16..128) Quantile Dispersion
  3. Multi-Topology Scale Sweeps (grid_2d, small_world, random_geometric; N=16..128)
  4. Concurrent Multi-Flow MeshDefenseNode Thread Contention Sweep (w=1..16)
  5. Formal 8-Invariant Protocol Security Proof Audit
"""

from __future__ import annotations

from mesh_iot_cryptoguard.blue_engine import MeshSecurityProofAuditor
from mesh_iot_cryptoguard.models import MeshCipherId
from mesh_iot_cryptoguard.red_engine import MeshScaleDispersionAnalyzer


def benchmark_cipher_dispersion() -> None:
    print("=" * 108)
    print(" 1. DUAL-LAYER CIPHER QUANTILE & 95% CI SWEEP (20 TRIALS x 200 FRAMES)")
    print("=" * 108)
    stats = MeshScaleDispersionAnalyzer.run_cipher_quantile_sweep(
        payload_sizes=(64, 256, 1024, 4096),
        trials=20,
        frames_per_trial=200,
    )
    for cipher in (
        MeshCipherId.AES_128_CCM,
        MeshCipherId.AES_256_GCM,
        MeshCipherId.CHACHA20_POLY1305,
    ):
        print(f"\n--- {cipher.name} ---")
        for size in (64, 256, 1024, 4096):
            for op in ("seal", "rewrap", "open"):
                s = stats[(cipher, size, op)]
                print(
                    f"  {size:4d} B {op:<6} | mean={s.mean_us:5.2f} us "
                    f"(95% CI [{s.ci95_low_us:5.2f}, {s.ci95_high_us:5.2f}]) | "
                    f"P50={s.p50_us:5.2f} IQR={s.iqr_us:4.2f} P99={s.p99_us:5.2f} | "
                    f"CV={s.cv:5.3f} P99/P50={s.tail_amplification_ratio:4.2f}x | "
                    f"{s.mean_throughput_mib_s:6.1f} MiB/s"
                )


def benchmark_epoch_rekey_dispersion() -> None:
    print("\n" + "=" * 108)
    print(" 2. KEY-EVOLUTION & GROUP-REKEY QUANTILE DISPERSION (20 TRIALS, N=16..128)")
    print("=" * 108)
    stats = MeshScaleDispersionAnalyzer.run_epoch_rekey_quantile_sweep(
        member_counts=(16, 32, 64, 128),
        trials=20,
        ops_per_trial=25,
    )
    for key, s in stats.items():
        print(
            f"{key:<22} | mean={s.mean_us:7.2f} us "
            f"(95% CI [{s.ci95_low_us:7.2f}, {s.ci95_high_us:7.2f}]) | "
            f"P50={s.p50_us:7.2f} IQR={s.iqr_us:6.2f} P99={s.p99_us:7.2f} | "
            f"CV={s.cv:5.3f} P99/P50={s.tail_amplification_ratio:4.2f}x"
        )


def benchmark_multi_topology_scale() -> None:
    print("\n" + "=" * 108)
    print(" 3. MULTI-TOPOLOGY SCALE SWEEP (16-128 NODES, 150 PKTS/CFG, 30% REPLAY + RELAY TAMPER)")
    print("=" * 108)
    pts = MeshScaleDispersionAnalyzer.run_multi_topology_scale_sweep(
        topologies=("grid_2d", "small_world", "random_geometric"),
        node_counts=(16, 32, 64, 128),
        frames_per_config=150,
        replay_ratio=0.30,
        payload_bytes=256,
        cipher_id=MeshCipherId.AES_256_GCM,
        seed=42,
    )
    for pt in pts:
        ls = pt.latency_summary
        print(
            f"{pt.topology:<16} N={pt.num_nodes:3d} (E={pt.num_edges:3d}, deg={pt.avg_degree:4.2f}) | "
            f"hops={pt.primary_hops:2d}->{pt.rerouted_hops:2d} | setup={pt.setup_ms:5.1f} ms | "
            f"fps={pt.throughput_fps:7.1f} | PDR={pt.pdr_pct:5.1f}% | "
            f"replays={pt.pre_aead_replays_blocked:2d} | "
            f"P50={ls.p50_us:6.1f} us IQR={ls.iqr_us:5.1f} P99={ls.p99_us:6.1f} us (P99/P50={ls.tail_amplification_ratio:4.2f}x)"
        )


def benchmark_thread_scaling() -> None:
    print("\n" + "=" * 108)
    print(" 4. CONCURRENT MULTI-FLOW MESH CONTENTION SWEEP (32-NODE GRID, 16 FLOWS, 20% REPLAYS)")
    print("=" * 108)
    pts = MeshScaleDispersionAnalyzer.run_concurrent_mesh_thread_sweep(
        worker_counts=(1, 2, 4, 8, 16),
        num_nodes=32,
        num_flows=16,
        frames_per_flow=100,
        replay_ratio=0.20,
        payload_bytes=256,
        cipher_id=MeshCipherId.AES_256_GCM,
    )
    for pt in pts:
        ls = pt.latency_summary
        print(
            f"w={pt.worker_threads:2d} | wall={pt.wall_ms:6.2f} ms | fps={pt.aggregate_fps:7.1f} | "
            f"deliv={pt.delivered:4d} pre_aead={pt.pre_aead_blocked:3d} | "
            f"P50={ls.p50_us:6.1f} us P95={ls.p95_us:6.1f} us P99={ls.p99_us:6.1f} us (P99/P50={ls.tail_amplification_ratio:4.2f}x)"
        )


def run_security_proof_audit() -> None:
    print("\n" + "=" * 108)
    print(" 5. FORMAL 8-INVARIANT PROTOCOL SECURITY PROOF AUDIT")
    print("=" * 108)
    report = MeshSecurityProofAuditor.run_full_audit()
    for res in report.results:
        status = "PASS" if res.passed else "FAIL"
        print(
            f"[{status}] {res.invariant_id} ({res.rfc_reference:<28}) | "
            f"trials={res.trials_executed:3d} | {res.title} -> {res.detail}"
        )
    print(f"\nAudit Summary: {report.passed_invariants}/{report.total_invariants} invariants verified.")


if __name__ == "__main__":
    benchmark_cipher_dispersion()
    benchmark_epoch_rekey_dispersion()
    benchmark_multi_topology_scale()
    benchmark_thread_scaling()
    run_security_proof_audit()
