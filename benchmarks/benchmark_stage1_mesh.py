"""
Empirical Stage 1 Benchmark Harness for Mesh-IoT-CryptoGuard.
Measures real OpenSSL C AEAD/HMAC/Ed25519 timings and isolated virtual mesh behavior.
"""

from __future__ import annotations

import os
import statistics
import time

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import (
    DualLayerMeshCodec,
    MeshIdentityManager,
)
from mesh_iot_cryptoguard.blue_engine.mesh_guard import MeshDefenseNode, SybilJoinLimiter
from mesh_iot_cryptoguard.models import MeshCipherId
from mesh_iot_cryptoguard.red_engine.mesh_adversary import (
    MeshAdversaryEngine,
    MeshTopologySimulator,
)


def percentile(sorted_vals: list[float], p: float) -> float:
    idx = min(len(sorted_vals) - 1, max(0, int(round((p / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def bench_dual_layer_ciphers() -> None:
    print("=== 1. Dual-Layer E2E AEAD + Hop-Link MAC Microbenchmarks (2,000 frames) ===")
    root = os.urandom(32)
    link_key = os.urandom(32)
    iterations = 2000

    for cipher in (
        MeshCipherId.AES_128_CCM,
        MeshCipherId.AES_256_GCM,
        MeshCipherId.CHACHA20_POLY1305,
    ):
        mat = MeshIdentityManager.derive_e2e_material(root, 1, 8, 1, cipher)
        for size in (64, 256, 1024):
            pt = os.urandom(size)
            seal_lat = []
            frames = []
            for seq in range(iterations):
                t0 = time.perf_counter_ns()
                f = DualLayerMeshCodec.seal_frame(mat, seq, 1, 2, 1, 12, pt, link_key)
                t1 = time.perf_counter_ns()
                seal_lat.append((t1 - t0) / 1000.0)
                frames.append(f)

            rewrap_lat = []
            for f in frames:
                t0 = time.perf_counter_ns()
                _ = DualLayerMeshCodec.verify_hop_mac(link_key, f)
                _ = DualLayerMeshCodec.rewrap_hop(f, link_key, 2, 3, 2, 11)
                t1 = time.perf_counter_ns()
                rewrap_lat.append((t1 - t0) / 1000.0)

            open_lat = []
            for f in frames:
                t0 = time.perf_counter_ns()
                _ = DualLayerMeshCodec.verify_hop_mac(link_key, f)
                _ = DualLayerMeshCodec.open_e2e(mat, f)
                t1 = time.perf_counter_ns()
                open_lat.append((t1 - t0) / 1000.0)

            seal_s = sorted(seal_lat)
            rewrap_s = sorted(rewrap_lat)
            open_s = sorted(open_lat)
            seal_mib = (size * iterations / (1024 * 1024)) / (sum(seal_lat) / 1e6)
            open_mib = (size * iterations / (1024 * 1024)) / (sum(open_lat) / 1e6)
            print(
                f"  {cipher.name:<18} {size:4d} B | "
                f"Seal: {statistics.mean(seal_lat):5.2f} us ({seal_mib:6.1f} MiB/s) | "
                f"RelayHop: {statistics.mean(rewrap_lat):5.2f} us (P99 {percentile(rewrap_s,99):5.2f}) | "
                f"Open: {statistics.mean(open_lat):5.2f} us (P99 {percentile(open_s,99):5.2f}, {open_mib:6.1f} MiB/s)"
            )


def bench_multihop_and_unix_ipc() -> None:
    print("\n=== 2. 4-Hop Virtual Mesh & AF_UNIX SOCK_DGRAM Delivery (500 packets, 256 B) ===")
    pt = os.urandom(256)
    for cipher in (
        MeshCipherId.AES_128_CCM,
        MeshCipherId.AES_256_GCM,
        MeshCipherId.CHACHA20_POLY1305,
    ):
        sim = MeshTopologySimulator(num_nodes=8, cipher_id=cipher)
        e2e = sim.setup_e2e_session(1, 8, 1)
        t0 = time.perf_counter_ns()
        for seq in range(1, 501):
            dec, _ = sim.send_multihop(e2e, seq, pt)
            assert dec.accepted
        t1 = time.perf_counter_ns()
        inmem_us = ((t1 - t0) / 1000.0) / 500.0

        t2 = time.perf_counter_ns()
        for seq in range(501, 1001):
            dec = sim.send_over_unix_dgram_chain(e2e, seq, pt)
            assert dec.accepted
        t3 = time.perf_counter_ns()
        ipc_us = ((t3 - t2) / 1000.0) / 500.0
        ipc_fps = 500.0 / ((t3 - t2) / 1e9)
        print(
            f"  {cipher.name:<18} | InMem 4-hop: {inmem_us:6.2f} us/pkt | "
            f"AF_UNIX 4-hop IPC: {ipc_us:6.2f} us/pkt ({ipc_fps:7.1f} pkt/s)"
        )


def bench_replay_storm_defense() -> None:
    print("\n=== 3. 80% Multi-Hop Replay Storm Mitigation (5,000 frames, 4 hops, 1,024 B) ===")
    for cipher in (MeshCipherId.AES_128_CCM, MeshCipherId.CHACHA20_POLY1305):
        sim_unprot = MeshTopologySimulator(num_nodes=8, cipher_id=cipher)
        e2e_unprot = sim_unprot.setup_e2e_session(1, 8, 1)
        pt = os.urandom(1024)
        # Pre-seal 1,000 first-hop frames from node 1 -> node 2
        link_1_2_u = sim_unprot.nodes[1].link_keys[2]
        legit_u = [
            DualLayerMeshCodec.seal_frame(e2e_unprot, seq, 1, 2, 1, 12, pt, link_1_2_u)
            for seq in range(1, 1001)
        ]
        storm_u, _, n_rep = MeshAdversaryEngine.build_replay_storm(
            legit_u, replay_ratio=0.80, seed=42
        )

        # Unprotected 4-hop path: relays forward without dedup, dst decrypts every frame
        t0 = time.perf_counter_ns()
        for f, _ in storm_u:
            for nid in (2, 3, 4):
                sim_unprot.nodes[nid].dedup._entries.clear()
            sim_unprot.nodes[8].dedup._entries.clear()
            cur = f
            for u, nxt in ((2, 3), (3, 4), (4, 8)):
                dec = sim_unprot.nodes[u].process_frame(cur, lambda _d, x=nxt: x)
                cur = dec.wire_frame
            _ = sim_unprot.nodes[8].process_frame(cur)
        t1 = time.perf_counter_ns()
        unprot_ms = (t1 - t0) / 1e6

        # Guarded 4-hop path: ingress relay (node 2) drops replays pre-E2E-AEAD & stops forwarding
        sim_guard = MeshTopologySimulator(num_nodes=8, cipher_id=cipher)
        e2e_guard = sim_guard.setup_e2e_session(1, 8, 1)
        link_1_2_g = sim_guard.nodes[1].link_keys[2]
        legit_g = [
            DualLayerMeshCodec.seal_frame(e2e_guard, seq, 1, 2, 1, 12, pt, link_1_2_g)
            for seq in range(1, 1001)
        ]
        storm_g, _, _ = MeshAdversaryEngine.build_replay_storm(
            legit_g, replay_ratio=0.80, seed=42
        )
        t2 = time.perf_counter_ns()
        for f, _ in storm_g:
            cur = f
            for u, nxt in ((2, 3), (3, 4), (4, 8)):
                dec = sim_guard.nodes[u].process_frame(cur, lambda _d, x=nxt: x)
                if not dec.accepted or dec.wire_frame is None:
                    cur = None
                    break
                cur = dec.wire_frame
            if cur is not None:
                _ = sim_guard.nodes[8].process_frame(cur)
        t3 = time.perf_counter_ns()
        prot_ms = (t3 - t2) / 1e6
        reduction = (1.0 - prot_ms / unprot_ms) * 100.0
        print(
            f"  {cipher.name:<18} | Unprotected 4-hop: {unprot_ms:6.2f} ms (5,000 AEAD, 20,000 hops) -> "
            f"Guarded: {prot_ms:6.2f} ms ({sim_guard.nodes[8].telemetry.e2e_aead_invocations} AEAD, "
            f"{sim_guard.nodes[2].telemetry.dropped_pre_aead_loop}/{n_rep} blocked at Hop-1, "
            f"-{reduction:.1f}% mesh CPU)"
        )


def bench_sybil_join_flood() -> None:
    print("\n=== 4. 85% Sybil Join Flood Defense (2,000 Join Requests) ===")
    identities = {nid: MeshIdentityManager(nid) for nid in range(1, 33)}
    pub_reg = {nid: ident.ed25519_public_bytes for nid, ident in identities.items()}
    limiter = SybilJoinLimiter(cookie_secret=os.urandom(32), burst=64.0, refill_per_sec=1000.0)
    reqs, n_valid, n_sybil = MeshAdversaryEngine.build_sybil_join_flood(
        limiter, identities, total_requests=2000, flood_ratio=0.85, seed=99
    )

    # Unprotected Ed25519-first baseline
    t0 = time.perf_counter_ns()
    for req, _ in reqs:
        msg = req.node_id.to_bytes(4, "big") + req.nonce + req.cookie
        _ = MeshIdentityManager.verify_identity(req.ed25519_pub, msg, req.signature)
    t1 = time.perf_counter_ns()
    unprot_ms = (t1 - t0) / 1e6

    # Protected pre-Ed25519 cookie + registry + token bucket
    t2 = time.perf_counter_ns()
    ed_calls = 0
    blocked_pre = 0
    accepted_valid = 0
    for req, is_sybil in reqs:
        dec = limiter.verify_join(req, lambda nid: pub_reg.get(nid))
        if dec.ed25519_invoked:
            ed_calls += 1
        if not is_sybil and dec.accepted:
            accepted_valid += 1
        if is_sybil and not dec.accepted and not dec.ed25519_invoked:
            blocked_pre += 1
    t3 = time.perf_counter_ns()
    prot_ms = (t3 - t2) / 1e6
    reduction = (1.0 - prot_ms / unprot_ms) * 100.0
    print(
        f"  Ed25519-First: {unprot_ms:6.2f} ms (2,000 Ed25519) -> "
        f"Pre-Ed25519 Guard: {prot_ms:6.2f} ms ({ed_calls} Ed25519, "
        f"{blocked_pre}/{n_sybil} Sybil blocked pre-sig, {accepted_valid}/{n_valid} valid accepted, "
        f"-{reduction:.1f}% CPU)"
    )


def bench_self_healing_quarantine() -> None:
    print("\n=== 5. Rogue-Relay Quarantine & Self-Healing Rerouting (500 packets) ===")
    sim = MeshTopologySimulator(
        num_nodes=8, cipher_id=MeshCipherId.CHACHA20_POLY1305, quarantine_threshold=3
    )
    e2e = sim.setup_e2e_session(1, 8, 1)
    link_4_8 = sim.nodes[4].link_keys[8]

    def rogue_hook(relay_id: int, frame: bytes) -> bytes:
        if relay_id == 4:
            return MeshAdversaryEngine.mutate_payload_with_valid_hop_mac(frame, link_4_8)
        return frame

    delivered = 0
    quarantined_at_seq = None
    t0 = time.perf_counter_ns()
    for seq in range(1, 501):
        dec, _ = sim.send_multihop(e2e, seq, b"mesh-telemetry", relay_hook=rogue_hook)
        if dec.accepted:
            delivered += 1
        elif quarantined_at_seq is None and sim.nodes[8].trust.is_quarantined(4):
            quarantined_at_seq = seq
    t1 = time.perf_counter_ns()
    print(
        f"  Delivered: {delivered}/500 ({delivered / 5.0:.1f}%) | "
        f"Rogue Relay 4 quarantined at packet #{quarantined_at_seq} | "
        f"Total wall time: {(t1 - t0) / 1e6:.2f} ms"
    )


if __name__ == "__main__":
    bench_dual_layer_ciphers()
    bench_multihop_and_unix_ipc()
    bench_replay_storm_defense()
    bench_sybil_join_flood()
    bench_self_healing_quarantine()
