"""
Empirical Stage 3 Benchmark Harness for Mesh-IoT-CryptoGuard.
Measures:
  1. Epoch Key-Evolution Microbenchmarks (Symmetric HKDF, X25519 PCS Ratchet,
     Group Rekey Wrapping at N={8, 16, 32, 64}, Signed Rekey/Revocation Codecs)
  2. Forward Secrecy (FS), Post-Compromise Security (PCS) & RFC 7748 Torsion Audit
  3. Live Isolated AF_UNIX / 127.0.0.1 Loopback UDP Multi-Epoch Rotation & Revocation Stress
"""

from __future__ import annotations

import os
import statistics
import time
from typing import Dict, List

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import MeshIdentityManager
from mesh_iot_cryptoguard.blue_engine.mesh_epochs import (
    EpochRekeyCodec,
    GroupRekeyDistributor,
    KeyEvolvingEpochSchedule,
    NodeRevocationCodec,
    NodeRevocationList,
)
from mesh_iot_cryptoguard.models import MeshCipherId, TransportMode
from mesh_iot_cryptoguard.red_engine.epoch_adversary import (
    EpochCompromiseAuditHarness,
    EpochDaemonStressHarness,
)


def _measure_ns(fn, iterations: int = 1000) -> Dict[str, float]:
    samples: List[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        samples.append((t1 - t0) / 1000.0)
    samples.sort()
    p99_idx = min(len(samples) - 1, int(0.99 * (len(samples) - 1)))
    return {
        "mean_us": statistics.mean(samples),
        "p50_us": statistics.median(samples),
        "p99_us": samples[p99_idx],
        "ops_s": 1_000_000.0 / max(1e-9, statistics.mean(samples)),
    }


def bench_epoch_primitives() -> None:
    print("=== 1. Key-Evolution & Control-Plane Microbenchmarks ===")
    sched = KeyEvolvingEpochSchedule(initial_epoch=1, retain_grace_epochs=1)
    sym_stats = _measure_ns(sched.advance_symmetric_epoch, iterations=2000)
    print(
        f"  Symmetric HKDF Epoch Step : mean={sym_stats['mean_us']:6.2f} us | "
        f"P99={sym_stats['p99_us']:6.2f} us | {sym_stats['ops_s']:9.1f} ops/s"
    )

    peer_sk = X25519PrivateKey.generate()
    peer_pub = peer_sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    pcs_sched = KeyEvolvingEpochSchedule(initial_epoch=1, retain_grace_epochs=1)
    pcs_stats = _measure_ns(lambda: pcs_sched.advance_pcs_epoch(peer_pub), iterations=1000)
    print(
        f"  X25519 PCS Ratchet (w/key): mean={pcs_stats['mean_us']:6.2f} us | "
        f"P99={pcs_stats['p99_us']:6.2f} us | {pcs_stats['ops_s']:9.1f} ops/s"
    )

    pre_sk = X25519PrivateKey.generate()
    pcs_fixed = KeyEvolvingEpochSchedule(initial_epoch=1, retain_grace_epochs=1)
    pcs_ecdh_stats = _measure_ns(
        lambda: pcs_fixed.advance_pcs_epoch(peer_pub, local_ephemeral_sk=pre_sk),
        iterations=1000,
    )
    print(
        f"  X25519 PCS Ratchet (ECDH) : mean={pcs_ecdh_stats['mean_us']:6.2f} us | "
        f"P99={pcs_ecdh_stats['p99_us']:6.2f} us | {pcs_ecdh_stats['ops_s']:9.1f} ops/s"
    )

    coord = MeshIdentityManager(1)
    auth_pubs = {1: coord.ed25519_public_bytes}
    rekey_bytes = EpochRekeyCodec.sign_rekey(coord, new_epoch=2, ephemeral_x25519_pub=peer_pub)
    rekey_sign_stats = _measure_ns(
        lambda: EpochRekeyCodec.sign_rekey(coord, new_epoch=2, ephemeral_x25519_pub=peer_pub),
        iterations=1000,
    )
    rekey_ver_stats = _measure_ns(
        lambda: EpochRekeyCodec.verify_rekey(rekey_bytes, auth_pubs),
        iterations=1000,
    )
    print(
        f"  EpochRekeyCodec (116 B)   : sign={rekey_sign_stats['mean_us']:6.2f} us | "
        f"verify={rekey_ver_stats['mean_us']:6.2f} us"
    )

    rev_bytes = NodeRevocationCodec.sign_revocation(coord, revoked_node_id=4, effective_epoch=2, crl_seq=1)
    rev_ver_stats = _measure_ns(
        lambda: NodeRevocationCodec.verify_revocation(rev_bytes, auth_pubs),
        iterations=1000,
    )
    print(f"  NodeRevocationCodec (92 B): verify={rev_ver_stats['mean_us']:6.2f} us")


def bench_group_rekey_scaling() -> None:
    print("\n=== 2. Group X25519 Rekey Distribution Scaling (1 Revoked Node Excluded) ===")
    coord = MeshIdentityManager(1)
    for n_nodes in (8, 16, 32, 64):
        nrl = NodeRevocationList({1: coord.ed25519_public_bytes})
        nrl.revoke_local(node_id=4, effective_epoch=2, crl_seq=1)
        members = {nid: MeshIdentityManager(nid) for nid in range(1, n_nodes + 1)}
        dist = GroupRekeyDistributor(
            coordinator_identity=coord,
            revocation_list=nrl,
            member_x25519_pubs={nid: m.x25519_public_bytes for nid, m in members.items()},
        )
        t0 = time.perf_counter_ns()
        iters = 50
        for ep in range(2, 2 + iters):
            _, _, envs = dist.issue_group_rekey(new_epoch=ep)
            assert 4 not in envs and len(envs) == n_nodes - 1
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        per_rekey_us = (dt_ms * 1000.0) / iters

        sample_env = envs[2]
        unwrap_stats = _measure_ns(
            lambda: GroupRekeyDistributor.unwrap_envelope(
                sample_env, coordinator_id=1, member_x25519_sk=members[2].x25519_private_key
            ),
            iterations=500,
        )
        print(
            f"  N={n_nodes:<2d} (active={n_nodes - 1:<2d}) | issue={per_rekey_us:7.2f} us/epoch | "
            f"member_unwrap={unwrap_stats['mean_us']:6.2f} us"
        )


def bench_compromise_audit() -> None:
    print("\n=== 3. Forward Secrecy, PCS & RFC 7748 Torsion Security Audit ===")
    res = EpochCompromiseAuditHarness.run_audit(frames_per_epoch=200)
    print(
        f"  Torsion Vectors Rejected : {res.torsion_vectors_rejected}/{res.torsion_vectors_total}\n"
        f"  FS Past Frames Blocked   : {res.fs_past_frames_blocked}/{res.fs_past_frames_total}\n"
        f"  Sym-Only Compromised Exp.: {res.sym_compromised_frames_exposed}/{res.pcs_future_frames_total}\n"
        f"  PCS Post-Ratchet Blocked : {res.pcs_future_frames_blocked}/{res.pcs_future_frames_total}\n"
        f"  Revoked Excluded Envs    : {res.revoked_node_excluded_from_envelopes}\n"
        f"  Revoked Pre-AEAD Drops   : {res.revoked_frames_dropped_pre_aead}/20"
    )


def bench_live_daemon_epoch_rotation() -> None:
    print("\n=== 4. Live Multi-Epoch Daemon Rotation & Node Revocation (450 Pkts, Epochs 1->2->3) ===")
    for mode in (TransportMode.AF_UNIX_DGRAM, TransportMode.LOOPBACK_UDP):
        for cipher in (MeshCipherId.AES_256_GCM, MeshCipherId.CHACHA20_POLY1305):
            r = EpochDaemonStressHarness.run_epoch_stress(
                transport_mode=mode,
                cipher_id=cipher,
                packets_per_epoch=150,
                payload_size=256,
                revoked_relay_id=4,
                forged_rekey_count=20,
                forged_revocation_count=20,
                stale_replay_count=50,
                revoked_node_probe_count=30,
            )
            print(
                f"  {mode.value:<14} {cipher.name:<18} | PDR={r.pdr_pct:5.1f}% ({r.delivered}/{r.total_sent}) | "
                f"{r.throughput_fps:6.1f} fps | P50={r.latency_p50_us:6.1f} us | P99={r.latency_p99_us:6.1f} us | "
                f"rev_blk={r.revoked_frames_blocked} | stale_blk={r.stale_epoch_frames_blocked} | "
                f"forged_rej={r.rekey_notices_forged_rejected}+{r.revocation_notices_forged_rejected}"
            )


def main() -> None:
    bench_epoch_primitives()
    bench_group_rekey_scaling()
    bench_compromise_audit()
    bench_live_daemon_epoch_rotation()


if __name__ == "__main__":
    main()
