"""
Empirical Stage 2 Benchmark Harness for Mesh-IoT-CryptoGuard.
Measures isolated AF_UNIX SOCK_DGRAM and 127.0.0.1 loopback UDP multi-hop daemon
throughput, tail latency, Hop-Link ARQ recovery under Gilbert-Elliott fades and
IEEE 802.15.4 CSMA/CA collisions, concurrent flow scaling, and combined adversarial defense.
"""

from __future__ import annotations

from mesh_iot_cryptoguard.models import (
    ChannelModelConfig,
    MeshCipherId,
    TransportMode,
)
from mesh_iot_cryptoguard.red_engine.wireless_channel import MeshDaemonStressHarness


def bench_transport_baselines() -> None:
    print("=== 1. Isolated 4-Hop Daemon Transport Baselines (500 packets, Clean Channel) ===")
    for mode in (TransportMode.AF_UNIX_DGRAM, TransportMode.LOOPBACK_UDP):
        for cipher in (MeshCipherId.AES_256_GCM, MeshCipherId.CHACHA20_POLY1305):
            for arq in (False, True):
                r = MeshDaemonStressHarness.run_stress(
                    transport_mode=mode,
                    cipher_id=cipher,
                    num_packets=500,
                    payload_size=256,
                    arq_enabled=arq,
                    max_retries=2,
                    ack_timeout_s=0.015,
                    channel_config=ChannelModelConfig(mode="bernoulli", bernoulli_loss=0.0, seed=42),
                    send_timeout_s=0.10,
                )
                print(
                    f"  {mode.value:<14} {cipher.name:<18} ARQ={str(arq):<5} | "
                    f"PDR={r.pdr_pct:5.1f}% | {r.throughput_fps:7.1f} fps | "
                    f"P50={r.latency_p50_us:6.1f} us | P95={r.latency_p95_us:6.1f} us | "
                    f"P99={r.latency_p99_us:6.1f} us"
                )


def bench_wireless_loss_and_csma_sweep() -> None:
    print("\n=== 2. Gilbert-Elliott Fade & CSMA/CA Collision Sweep (250 packets, AF_UNIX_DGRAM) ===")
    profiles = [
        (
            "Mild (2% loss, 2% coll, 5% ACK loss)",
            ChannelModelConfig(
                mode="gilbert_elliott",
                p_good_to_bad=0.04,
                p_bad_to_good=0.50,
                loss_in_good=0.005,
                loss_in_bad=0.25,
                collision_prob=0.02,
                cca_busy_prob=0.05,
                ack_loss_prob=0.05,
                seed=101,
            ),
        ),
        (
            "Moderate (5% fade, 5% coll, 10% ACK loss)",
            ChannelModelConfig(
                mode="gilbert_elliott",
                p_good_to_bad=0.08,
                p_bad_to_good=0.40,
                loss_in_good=0.015,
                loss_in_bad=0.40,
                collision_prob=0.05,
                cca_busy_prob=0.10,
                ack_loss_prob=0.10,
                seed=202,
            ),
        ),
        (
            "Severe (10% fade, 8% coll, 15% ACK loss)",
            ChannelModelConfig(
                mode="gilbert_elliott",
                p_good_to_bad=0.12,
                p_bad_to_good=0.35,
                loss_in_good=0.025,
                loss_in_bad=0.50,
                collision_prob=0.08,
                cca_busy_prob=0.15,
                ack_loss_prob=0.15,
                seed=303,
            ),
        ),
    ]

    for label, cfg in profiles:
        no_arq = MeshDaemonStressHarness.run_stress(
            transport_mode=TransportMode.AF_UNIX_DGRAM,
            num_packets=250,
            payload_size=256,
            arq_enabled=False,
            channel_config=cfg,
            concurrency=4,
            send_timeout_s=0.04,
        )
        with_arq = MeshDaemonStressHarness.run_stress(
            transport_mode=TransportMode.AF_UNIX_DGRAM,
            num_packets=250,
            payload_size=256,
            arq_enabled=True,
            max_retries=3,
            ack_timeout_s=0.012,
            channel_config=cfg,
            concurrency=4,
            send_timeout_s=0.12,
        )
        print(f"  [{label}]")
        print(
            f"    No-ARQ   : PDR={no_arq.pdr_pct:5.1f}% ({no_arq.delivered}/250) | "
            f"Drops={no_arq.channel_drops} Coll={no_arq.csma_collisions} | "
            f"P50={no_arq.latency_p50_us:6.1f} us P99={no_arq.latency_p99_us:6.1f} us | "
            f"FP_Quar={no_arq.false_positive_quarantines}"
        )
        print(
            f"    Hop-ARQ  : PDR={with_arq.pdr_pct:5.1f}% ({with_arq.delivered}/250) | "
            f"Retries={with_arq.hop_arq_retries} ReplaysSuppr={with_arq.pre_aead_replays_blocked} | "
            f"P50={with_arq.latency_p50_us:6.1f} us P99={with_arq.latency_p99_us:6.1f} us | "
            f"FP_Quar={with_arq.false_positive_quarantines}"
        )


def bench_concurrent_scaling() -> None:
    print("\n=== 3. Concurrent Multi-Flow Daemon Scaling (400 packets, 127.0.0.1 LOOPBACK_UDP, ARQ=True) ===")
    for workers in (1, 2, 4, 8):
        r = MeshDaemonStressHarness.run_stress(
            transport_mode=TransportMode.LOOPBACK_UDP,
            cipher_id=MeshCipherId.CHACHA20_POLY1305,
            num_packets=400,
            payload_size=256,
            arq_enabled=True,
            max_retries=2,
            ack_timeout_s=0.015,
            channel_config=ChannelModelConfig(mode="bernoulli", bernoulli_loss=0.0, seed=42),
            concurrency=workers,
            send_timeout_s=0.20,
        )
        print(
            f"  workers={workers} | PDR={r.pdr_pct:5.1f}% | {r.throughput_fps:7.1f} fps | "
            f"Wall={r.wall_ms:6.2f} ms | P50={r.latency_p50_us:6.1f} us | "
            f"P95={r.latency_p95_us:6.1f} us | P99={r.latency_p99_us:6.1f} us"
        )


def bench_combined_adversarial_and_wireless() -> None:
    print("\n=== 4. Combined Wireless Loss + Relay Tamper + Replay + Spoofed ACK/Quarantine (300 packets) ===")
    cfg = ChannelModelConfig(
        mode="gilbert_elliott",
        p_good_to_bad=0.06,
        p_bad_to_good=0.45,
        loss_in_good=0.01,
        loss_in_bad=0.35,
        collision_prob=0.04,
        cca_busy_prob=0.08,
        ack_loss_prob=0.08,
        seed=5150,
    )
    r = MeshDaemonStressHarness.run_stress(
        transport_mode=TransportMode.LOOPBACK_UDP,
        cipher_id=MeshCipherId.AES_256_GCM,
        num_packets=300,
        payload_size=256,
        arq_enabled=True,
        max_retries=3,
        ack_timeout_s=0.012,
        quarantine_threshold=3,
        channel_config=cfg,
        compromised_relays={4},
        replay_ratio=0.35,
        spoofed_ack_ratio=0.25,
        forged_quarantine_count=20,
        concurrency=1,
        send_timeout_s=0.15,
    )
    print(
        f"  PDR={r.pdr_pct:5.1f}% ({r.delivered}/300) | Quarantined={r.quarantined_relays} "
        f"(FP={r.false_positive_quarantines}) | VerifiedQ={r.quarantine_notices_verified} | "
        f"ForgedQ_Blocked={r.quarantine_notices_forged_rejected}/20 | "
        f"SpoofedACK_Blocked={r.spoofed_acks_rejected} | "
        f"PreAEAD_Replays_Blocked={r.pre_aead_replays_blocked} | "
        f"HopRetries={r.hop_arq_retries} | P50={r.latency_p50_us:6.1f} us P99={r.latency_p99_us:6.1f} us"
    )


if __name__ == "__main__":
    bench_transport_baselines()
    bench_wireless_loss_and_csma_sweep()
    bench_concurrent_scaling()
    bench_combined_adversarial_and_wireless()
