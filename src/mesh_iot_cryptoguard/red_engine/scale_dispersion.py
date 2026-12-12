"""
Red Engine Stage 4: Multi-Trial Quantile Dispersion, Multi-Topology Scale Sweeps
(16-128 Nodes) & Concurrent Mesh Thread Contention Analyzer.
"""

from __future__ import annotations

import concurrent.futures
import math
import os
import random
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import DualLayerMeshCodec, MeshIdentityManager
from mesh_iot_cryptoguard.blue_engine.mesh_epochs import (
    EpochRekeyCodec,
    GroupRekeyDistributor,
    KeyEvolvingEpochSchedule,
    NodeRevocationCodec,
    NodeRevocationList,
)
from mesh_iot_cryptoguard.models import (
    DropReason,
    HopHeader,
    MeshCipherId,
    QuantileVarianceSummary,
    ThreadScalePoint,
    TopologyScalePoint,
)
from mesh_iot_cryptoguard.red_engine.mesh_adversary import MeshTopologySimulator

# Two-sided Student-t 95% critical values (alpha = 0.05) for df = 1..30
_T_CRIT_95: Dict[int, float] = {
    1: 12.7062,
    2: 4.3027,
    3: 3.1824,
    4: 2.7764,
    5: 2.5706,
    6: 2.4469,
    7: 2.3646,
    8: 2.3060,
    9: 2.2622,
    10: 2.2281,
    11: 2.2010,
    12: 2.1788,
    13: 2.1604,
    14: 2.1448,
    15: 2.1314,
    16: 2.1199,
    17: 2.1098,
    18: 2.1009,
    19: 2.0930,
    20: 2.0860,
    21: 2.0796,
    22: 2.0739,
    23: 2.0687,
    24: 2.0639,
    25: 2.0595,
    26: 2.0555,
    27: 2.0518,
    28: 2.0484,
    29: 2.0452,
    30: 2.0423,
}


def _linear_quantile(sorted_vals: Sequence[float], q: float) -> float:
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = q * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def _student_t_95(df: int) -> float:
    if df <= 0:
        return 0.0
    if df in _T_CRIT_95:
        return _T_CRIT_95[df]
    z = 1.95996398454
    return z + (z ** 3 + z) / (4.0 * df)


def _grid_dimensions(num_nodes: int) -> Tuple[int, int]:
    best_r = 1
    for r in range(1, int(math.isqrt(num_nodes)) + 1):
        if num_nodes % r == 0:
            best_r = r
    return best_r, num_nodes // best_r


def _is_connected_and_redundant(num_nodes: int, adj: Dict[int, Set[int]], src: int, dst: int) -> bool:
    """Verify graph connectivity and at least two vertex-disjoint/alternate paths for src->dst."""
    from collections import deque

    def bfs_path(excluded: Optional[int] = None) -> Optional[List[int]]:
        q = deque([[src]])
        seen = {src}
        while q:
            path = q.popleft()
            u = path[-1]
            if u == dst:
                return path
            for v in sorted(adj.get(u, ())):
                if v != excluded and v not in seen:
                    seen.add(v)
                    q.append(path + [v])
        return None

    # Check global connectivity first
    visited = {src}
    stack = [src]
    while stack:
        u = stack.pop()
        for v in adj.get(u, ()):
            if v not in visited:
                visited.add(v)
                stack.append(v)
    if len(visited) != num_nodes:
        return False
    if any(len(adj.get(nid, ())) < 2 for nid in range(1, num_nodes + 1)):
        return False

    primary = bfs_path()
    if primary is None or len(primary) < 3:
        return False
    penultimate_relay = primary[-2]
    mid_relay = primary[len(primary) // 2]
    return bfs_path(excluded=penultimate_relay) is not None and bfs_path(excluded=mid_relay) is not None


class MeshScaleDispersionAnalyzer:
    """Statistical quantile analyzer and 16-128 node multi-topology scaling engine."""

    @staticmethod
    def summarize_latencies(
        samples_us: Sequence[float],
        payload_bytes: Optional[int] = None,
    ) -> QuantileVarianceSummary:
        """Compute nonparametric quantiles, IQR, CV, P99/P50 ratio, and Student-t 95% CI."""
        if not samples_us:
            raise ValueError("samples_us must be non-empty")

        ordered = sorted(float(x) for x in samples_us)
        n = len(ordered)
        mean_us = sum(ordered) / n

        if n > 1:
            var = sum((x - mean_us) ** 2 for x in ordered) / (n - 1)
            stdev_us = math.sqrt(var)
            se = stdev_us / math.sqrt(n)
            margin = _student_t_95(n - 1) * se
        else:
            stdev_us = 0.0
            margin = 0.0

        p25 = _linear_quantile(ordered, 0.25)
        p50 = _linear_quantile(ordered, 0.50)
        p75 = _linear_quantile(ordered, 0.75)
        p95 = _linear_quantile(ordered, 0.95)
        p99 = _linear_quantile(ordered, 0.99)
        cv = (stdev_us / mean_us) if mean_us > 0.0 else 0.0
        tail_amp = (p99 / p50) if p50 > 0.0 else 1.0
        throughput_mib_s = 0.0
        if payload_bytes is not None and payload_bytes > 0 and mean_us > 0.0:
            throughput_mib_s = (payload_bytes / (1024.0 * 1024.0)) / (mean_us * 1e-6)

        return QuantileVarianceSummary(
            sample_count=n,
            mean_us=mean_us,
            stdev_us=stdev_us,
            cv=cv,
            min_us=ordered[0],
            p25_us=p25,
            p50_us=p50,
            p75_us=p75,
            iqr_us=p75 - p25,
            p95_us=p95,
            p99_us=p99,
            max_us=ordered[-1],
            ci95_low_us=max(0.0, mean_us - margin),
            ci95_high_us=mean_us + margin,
            tail_amplification_ratio=tail_amp,
            mean_throughput_mib_s=throughput_mib_s,
        )

    @classmethod
    def run_cipher_quantile_sweep(
        cls,
        payload_sizes: Sequence[int] = (64, 256, 1024, 4096),
        trials: int = 20,
        frames_per_trial: int = 200,
    ) -> Dict[Tuple[MeshCipherId, int, str], QuantileVarianceSummary]:
        """Measure multi-trial Seal, RelayRewrap, and Open quantile dispersion across all 3 ciphers."""
        results: Dict[Tuple[MeshCipherId, int, str], QuantileVarianceSummary] = {}
        root = os.urandom(32)
        link_12 = os.urandom(32)
        link_23 = os.urandom(32)

        for cipher_id in (
            MeshCipherId.AES_128_CCM,
            MeshCipherId.AES_256_GCM,
            MeshCipherId.CHACHA20_POLY1305,
        ):
            mat = MeshIdentityManager.derive_e2e_material(
                root, src_id=1, dst_id=3, epoch=1, cipher_id=cipher_id
            )
            for size in payload_sizes:
                payload = os.urandom(size)
                seal_means: List[float] = []
                rewrap_means: List[float] = []
                open_means: List[float] = []

                seq_base = 1
                for _ in range(trials):
                    sealed: List[bytes] = []
                    t0 = time.perf_counter_ns()
                    for j in range(frames_per_trial):
                        sealed.append(
                            DualLayerMeshCodec.seal_frame(
                                mat,
                                seq_num=seq_base + j,
                                prev_hop=1,
                                next_hop=2,
                                hop_count=1,
                                ttl=8,
                                plaintext=payload,
                                link_key=link_12,
                            )
                        )
                    t1 = time.perf_counter_ns()

                    rewrapped: List[bytes] = []
                    t2 = time.perf_counter_ns()
                    for f in sealed:
                        assert DualLayerMeshCodec.verify_hop_mac(link_12, f)
                        rewrapped.append(
                            DualLayerMeshCodec.rewrap_hop(
                                f, link_23, new_prev_hop=2, new_next_hop=3, new_hop_count=2, new_ttl=7
                            )
                        )
                    t3 = time.perf_counter_ns()

                    t4 = time.perf_counter_ns()
                    for f in rewrapped:
                        assert DualLayerMeshCodec.verify_hop_mac(link_23, f)
                        _ = DualLayerMeshCodec.open_e2e(mat, f)
                    t5 = time.perf_counter_ns()

                    seq_base += frames_per_trial
                    seal_means.append((t1 - t0) / 1000.0 / frames_per_trial)
                    rewrap_means.append((t3 - t2) / 1000.0 / frames_per_trial)
                    open_means.append((t5 - t4) / 1000.0 / frames_per_trial)

                results[(cipher_id, size, "seal")] = cls.summarize_latencies(seal_means, size)
                results[(cipher_id, size, "rewrap")] = cls.summarize_latencies(rewrap_means, size)
                results[(cipher_id, size, "open")] = cls.summarize_latencies(open_means, size)

        return results

    @classmethod
    def run_epoch_rekey_quantile_sweep(
        cls,
        member_counts: Sequence[int] = (16, 32, 64, 128),
        trials: int = 20,
        ops_per_trial: int = 25,
    ) -> Dict[str, QuantileVarianceSummary]:
        """Measure multi-trial quantile dispersion for HKDF/X25519 epoch evolution & GroupRekey."""
        results: Dict[str, QuantileVarianceSummary] = {}

        sym_means: List[float] = []
        pcs_ecdh_means: List[float] = []
        pcs_full_means: List[float] = []
        rekey_verify_means: List[float] = []
        nrl_verify_means: List[float] = []

        coord = MeshIdentityManager(1)
        auth_pubs = {1: coord.ed25519_public_bytes}
        peer_eph_sk = X25519PrivateKey.generate()
        peer_eph_pub = peer_eph_sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        local_sk = X25519PrivateKey.generate()
        raw_rekey = EpochRekeyCodec.sign_rekey(coord, new_epoch=2, ephemeral_x25519_pub=peer_eph_pub)
        raw_nrl = NodeRevocationCodec.sign_revocation(coord, revoked_node_id=4, effective_epoch=2, crl_seq=1)

        for _ in range(trials):
            sched_sym = KeyEvolvingEpochSchedule(initial_epoch=1, retain_grace_epochs=1)
            t0 = time.perf_counter_ns()
            for _ in range(ops_per_trial):
                sched_sym.advance_symmetric_epoch()
            t1 = time.perf_counter_ns()
            sym_means.append((t1 - t0) / 1000.0 / ops_per_trial)

            sched_pcs = KeyEvolvingEpochSchedule(initial_epoch=1, retain_grace_epochs=1)
            t2 = time.perf_counter_ns()
            for _ in range(ops_per_trial):
                sched_pcs.advance_pcs_epoch(peer_eph_pub, local_ephemeral_sk=local_sk)
            t3 = time.perf_counter_ns()
            pcs_ecdh_means.append((t3 - t2) / 1000.0 / ops_per_trial)

            sched_pcs_full = KeyEvolvingEpochSchedule(initial_epoch=1, retain_grace_epochs=1)
            t4 = time.perf_counter_ns()
            for _ in range(ops_per_trial):
                sched_pcs_full.advance_pcs_epoch(peer_eph_pub)
            t5 = time.perf_counter_ns()
            pcs_full_means.append((t5 - t4) / 1000.0 / ops_per_trial)

            t6 = time.perf_counter_ns()
            for _ in range(ops_per_trial):
                assert EpochRekeyCodec.verify_rekey(raw_rekey, auth_pubs) is not None
            t7 = time.perf_counter_ns()
            rekey_verify_means.append((t7 - t6) / 1000.0 / ops_per_trial)

            t8 = time.perf_counter_ns()
            for _ in range(ops_per_trial):
                assert NodeRevocationCodec.verify_revocation(raw_nrl, auth_pubs) is not None
            t9 = time.perf_counter_ns()
            nrl_verify_means.append((t9 - t8) / 1000.0 / ops_per_trial)

        results["sym_epoch_step"] = cls.summarize_latencies(sym_means)
        results["x25519_pcs_ecdh"] = cls.summarize_latencies(pcs_ecdh_means)
        results["x25519_pcs_keygen"] = cls.summarize_latencies(pcs_full_means)
        results["rekey_notice_verify"] = cls.summarize_latencies(rekey_verify_means)
        results["nrl_notice_verify"] = cls.summarize_latencies(nrl_verify_means)

        for n_members in member_counts:
            nrl = NodeRevocationList(auth_pubs)
            nrl.revoke_local(n_members, effective_epoch=2, crl_seq=1)
            pubs = {nid: MeshIdentityManager(nid).x25519_public_bytes for nid in range(1, n_members + 1)}
            dist = GroupRekeyDistributor(coord, nrl, pubs)
            batch_lat_us: List[float] = []
            for ep in range(2, trials + 2):
                ta = time.perf_counter_ns()
                _notice, _sec, envelopes = dist.issue_group_rekey(new_epoch=ep)
                tb = time.perf_counter_ns()
                assert len(envelopes) == n_members - 1
                batch_lat_us.append((tb - ta) / 1000.0)
            results[f"group_rekey_n{n_members}"] = cls.summarize_latencies(batch_lat_us)

        return results

    @staticmethod
    def build_topology_edges(
        topology: str, num_nodes: int, seed: int = 42
    ) -> List[Tuple[int, int]]:
        """
        Construct deterministic, biconnected virtual mesh topologies for 16..128 nodes:
          - grid_2d: 2D lattice with alternating diagonal backup links
          - small_world: bidirectional ring + +2 chords + seeded Watts-Strogatz shortcuts
          - random_geometric: 2D unit-square geometric graph with adaptive biconnected radius
        """
        if num_nodes < 8:
            raise ValueError("num_nodes must be >= 8")

        edge_set: Set[Tuple[int, int]] = set()

        def add_edge(u: int, v: int) -> None:
            if u != v:
                a, b = (u, v) if u < v else (v, u)
                edge_set.add((a, b))

        if topology == "grid_2d":
            rows, cols = _grid_dimensions(num_nodes)
            if rows == 1:
                # Fallback if prime: wrap into near-square rows
                rows = int(math.isqrt(num_nodes))
                cols = math.ceil(num_nodes / rows)

            def nid_at(r: int, c: int) -> int:
                return r * cols + c + 1

            for r in range(rows):
                for c in range(cols):
                    u = nid_at(r, c)
                    if u > num_nodes:
                        continue
                    if c + 1 < cols and nid_at(r, c + 1) <= num_nodes:
                        add_edge(u, nid_at(r, c + 1))
                    if r + 1 < rows and nid_at(r + 1, c) <= num_nodes:
                        add_edge(u, nid_at(r + 1, c))
                    if r + 1 < rows and c + 1 < cols and (r + c) % 2 == 0:
                        diag = nid_at(r + 1, c + 1)
                        if diag <= num_nodes:
                            add_edge(u, diag)

        elif topology == "small_world":
            rng = random.Random(seed + num_nodes)
            for i in range(num_nodes):
                u = i + 1
                add_edge(u, ((i + 1) % num_nodes) + 1)
                add_edge(u, ((i + 2) % num_nodes) + 1)
            # Deterministic chordal shortcuts (~1 shortcut per 4 nodes)
            step = max(3, num_nodes // 4)
            for i in range(0, num_nodes, 4):
                u = i + 1
                v = ((i + step + rng.randint(0, max(1, num_nodes // 8))) % num_nodes) + 1
                add_edge(u, v)

        elif topology == "random_geometric":
            rng = random.Random(seed + num_nodes * 7)
            coords: Dict[int, Tuple[float, float]] = {1: (0.05, 0.05), num_nodes: (0.95, 0.95)}
            for nid in range(2, num_nodes):
                coords[nid] = (rng.uniform(0.05, 0.95), rng.uniform(0.05, 0.95))

            radius = math.sqrt(2.8 * math.log(num_nodes) / (math.pi * num_nodes))
            while True:
                edge_set.clear()
                adj: Dict[int, Set[int]] = {nid: set() for nid in range(1, num_nodes + 1)}
                for u in range(1, num_nodes + 1):
                    ux, uy = coords[u]
                    for v in range(u + 1, num_nodes + 1):
                        vx, vy = coords[v]
                        if math.hypot(ux - vx, uy - vy) <= radius:
                            add_edge(u, v)
                            adj[u].add(v)
                            adj[v].add(u)
                if _is_connected_and_redundant(num_nodes, adj, 1, num_nodes) or radius >= 1.45:
                    break
                radius += 0.04
        else:
            raise ValueError(f"Unsupported topology: {topology}")

        return sorted(edge_set)

    @classmethod
    def run_multi_topology_scale_sweep(
        cls,
        topologies: Sequence[str] = ("grid_2d", "small_world", "random_geometric"),
        node_counts: Sequence[int] = (16, 32, 64, 128),
        frames_per_config: int = 150,
        replay_ratio: float = 0.30,
        payload_bytes: int = 256,
        cipher_id: MeshCipherId = MeshCipherId.AES_256_GCM,
        seed: int = 42,
    ) -> List[TopologyScalePoint]:
        """
        Evaluate mesh setup time, multi-hop forwarding throughput, quantile latency
        dispersion, pre-AEAD replay blocking, and self-healing BFS reroute recovery
        across 16-128 node topologies.
        """
        points: List[TopologyScalePoint] = []
        payload = b"S" * payload_bytes

        for topo in topologies:
            for num_nodes in node_counts:
                edges = cls.build_topology_edges(topo, num_nodes, seed=seed)
                t_setup_0 = time.perf_counter_ns()
                sim = MeshTopologySimulator(
                    num_nodes=num_nodes,
                    edges=edges,
                    cipher_id=cipher_id,
                    quarantine_threshold=3,
                )
                for node in sim.nodes.values():
                    node.max_hops = max(32, num_nodes)
                t_setup_1 = time.perf_counter_ns()
                setup_ms = (t_setup_1 - t_setup_0) / 1e6

                # Pick a distant destination with >=2 hops and an alternate path around penultimate relay
                best_dst = num_nodes
                primary_path = sim.shortest_path(1, best_dst)
                if (
                    primary_path is None
                    or len(primary_path) < 3
                    or sim.shortest_path(1, best_dst, excluded_nodes={primary_path[-2]}) is None
                ):
                    best_len = -1
                    for cand in range(num_nodes, 1, -1):
                        p = sim.shortest_path(1, cand)
                        if p is not None and len(p) > best_len:
                            pen = p[-2]
                            if sim.shortest_path(1, cand, excluded_nodes={pen}) is not None:
                                best_len = len(p)
                                best_dst = cand
                                primary_path = p

                assert primary_path is not None and len(primary_path) >= 3
                suspect_relay = primary_path[-2]
                rerouted_path = sim.shortest_path(1, best_dst, excluded_nodes={suspect_relay})
                assert rerouted_path is not None

                e2e_mat = sim.setup_e2e_session(1, best_dst, epoch=1)
                ttl = max(24, len(rerouted_path) + 6)
                replay_target = int(frames_per_config * replay_ratio)
                captured_replays: List[Tuple[int, int, bytes]] = []

                def relay_tamper(nid: int, frame: bytes) -> bytes:
                    if nid == suspect_relay:
                        buf = bytearray(frame)
                        buf[34] ^= 0x5A
                        hop_hdr = HopHeader.unpack(frame, offset=22)
                        resigned = bytes(buf[:-16]) + DualLayerMeshCodec.compute_hop_mac(
                            sim.nodes[nid].link_keys[hop_hdr.next_hop], bytes(buf[:-16])
                        )
                        return resigned
                    return frame

                latencies_us: List[float] = []
                delivered = 0
                replays_blocked = 0

                t_run_0 = time.perf_counter_ns()
                for seq in range(1, frames_per_config + 1):
                    active_path = sim.shortest_path(1, best_dst)
                    t_pkt_0 = time.perf_counter_ns()
                    dec, used_path = sim.send_multihop(
                        e2e_mat,
                        seq_num=seq,
                        plaintext=payload,
                        ttl=ttl,
                        relay_hook=relay_tamper if not sim.nodes[best_dst].trust.is_quarantined(suspect_relay) else None,
                    )
                    t_pkt_1 = time.perf_counter_ns()
                    if dec.accepted:
                        delivered += 1
                        latencies_us.append((t_pkt_1 - t_pkt_0) / 1000.0)
                        if active_path and len(active_path) >= 3 and len(captured_replays) < replay_target:
                            hop1 = active_path[1]
                            hop2 = active_path[2]
                            hop1_wire = DualLayerMeshCodec.seal_frame(
                                e2e_mat,
                                seq_num=seq,
                                prev_hop=1,
                                next_hop=hop1,
                                hop_count=1,
                                ttl=ttl,
                                plaintext=payload,
                                link_key=sim.nodes[1].link_keys[hop1],
                            )
                            captured_replays.append((hop1, hop2, hop1_wire))
                    elif dec.quarantined_neighbor is not None:
                        for node in sim.nodes.values():
                            node.trust.quarantined.add(dec.quarantined_neighbor)

                # Inject Hop-1 replay storm and verify 100% pre-AEAD suppression
                for hop1, hop2, rep_wire in captured_replays:
                    r_dec = sim.nodes[hop1].process_frame(
                        rep_wire, next_hop_resolver=lambda _d, nxt=hop2: nxt
                    )
                    if not r_dec.accepted and not r_dec.e2e_aead_invoked and r_dec.reason == DropReason.DUPLICATE_SEQ_LOOP:
                        replays_blocked += 1
                t_run_1 = time.perf_counter_ns()

                wall_ms = (t_run_1 - t_run_0) / 1e6
                total_ops = delivered + replays_blocked
                fps = total_ops / max(1e-9, wall_ms / 1000.0)
                avg_deg = (2.0 * len(edges)) / num_nodes
                pdr_pct = 100.0 * delivered / frames_per_config

                points.append(
                    TopologyScalePoint(
                        topology=topo,
                        num_nodes=num_nodes,
                        num_edges=len(edges),
                        avg_degree=avg_deg,
                        primary_hops=len(primary_path) - 1,
                        rerouted_hops=len(rerouted_path) - 1,
                        setup_ms=setup_ms,
                        delivery_wall_ms=wall_ms,
                        throughput_fps=fps,
                        pdr_pct=pdr_pct,
                        pre_aead_replays_blocked=replays_blocked,
                        quarantined_relay=suspect_relay if sim.nodes[best_dst].trust.is_quarantined(suspect_relay) else None,
                        latency_summary=cls.summarize_latencies(latencies_us, payload_bytes),
                    )
                )

        return points

    @classmethod
    def run_concurrent_mesh_thread_sweep(
        cls,
        worker_counts: Sequence[int] = (1, 2, 4, 8, 16),
        num_nodes: int = 32,
        num_flows: int = 16,
        frames_per_flow: int = 100,
        replay_ratio: float = 0.20,
        payload_bytes: int = 256,
        cipher_id: MeshCipherId = MeshCipherId.AES_256_GCM,
    ) -> List[ThreadScalePoint]:
        """
        Measure shared MeshDefenseNode RLock contention and P99/P50 tail amplification
        across 1..16 worker threads forwarding 16 concurrent multi-hop flows.
        """
        edges = cls.build_topology_edges("grid_2d", num_nodes, seed=42)
        payload = b"T" * payload_bytes
        points: List[ThreadScalePoint] = []

        for workers in worker_counts:
            sim = MeshTopologySimulator(
                num_nodes=num_nodes,
                edges=edges,
                cipher_id=cipher_id,
                quarantine_threshold=3,
            )
            for node in sim.nodes.values():
                node.max_hops = max(32, num_nodes)

            flow_tasks: List[Tuple[int, int, object, List[int]]] = []
            for idx in range(1, num_flows + 1):
                src_id = idx
                dst_id = num_nodes - idx + 1
                if src_id == dst_id:
                    continue
                path = sim.shortest_path(src_id, dst_id)
                if path and len(path) >= 2:
                    mat = sim.setup_e2e_session(src_id, dst_id, epoch=1)
                    flow_tasks.append((src_id, dst_id, mat, path))

            def run_flow(flow_idx: int, task: Tuple[int, int, object, List[int]]) -> Tuple[int, int, List[float]]:
                src_id, _dst_id, mat, path = task
                first_hop = path[1]
                local_lats: List[float] = []
                local_deliv = 0
                local_blocked = 0
                replay_count = int(frames_per_flow * replay_ratio)
                replay_wires: List[bytes] = []

                for seq in range(1, frames_per_flow + 1):
                    seq_unique = flow_idx * 100_000 + seq
                    wire = DualLayerMeshCodec.seal_frame(
                        mat,
                        seq_num=seq_unique,
                        prev_hop=src_id,
                        next_hop=first_hop,
                        hop_count=1,
                        ttl=24,
                        plaintext=payload,
                        link_key=sim.nodes[src_id].link_keys[first_hop],
                    )
                    if len(replay_wires) < replay_count:
                        replay_wires.append(wire)

                    t0 = time.perf_counter_ns()
                    curr_wire = wire
                    ok = False
                    for hop_i in range(1, len(path)):
                        curr_id = path[hop_i]
                        curr_node = sim.nodes[curr_id]
                        if hop_i == len(path) - 1:
                            dec = curr_node.process_frame(curr_wire)
                            ok = dec.accepted
                            break
                        nxt_id = path[hop_i + 1]
                        dec = curr_node.process_frame(curr_wire, next_hop_resolver=lambda _d, n=nxt_id: n)
                        if not dec.accepted or dec.wire_frame is None:
                            break
                        curr_wire = dec.wire_frame
                    t1 = time.perf_counter_ns()
                    if ok:
                        local_deliv += 1
                        local_lats.append((t1 - t0) / 1000.0)

                next_after_first = path[2] if len(path) > 2 else path[1]
                for rep_wire in replay_wires:
                    if len(path) == 2:
                        r_dec = sim.nodes[first_hop].process_frame(rep_wire)
                    else:
                        r_dec = sim.nodes[first_hop].process_frame(
                            rep_wire, next_hop_resolver=lambda _d, n=next_after_first: n
                        )
                    if not r_dec.accepted and not r_dec.e2e_aead_invoked and r_dec.reason == DropReason.DUPLICATE_SEQ_LOOP:
                        local_blocked += 1

                return local_deliv, local_blocked, local_lats

            t_all_0 = time.perf_counter_ns()
            all_lats: List[float] = []
            total_deliv = 0
            total_blocked = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(run_flow, i, task) for i, task in enumerate(flow_tasks)]
                for fut in concurrent.futures.as_completed(futs):
                    d, b, lats = fut.result()
                    total_deliv += d
                    total_blocked += b
                    all_lats.extend(lats)
            t_all_1 = time.perf_counter_ns()

            wall_ms = (t_all_1 - t_all_0) / 1e6
            total_frames = total_deliv + total_blocked
            fps = total_frames / max(1e-9, wall_ms / 1000.0)
            points.append(
                ThreadScalePoint(
                    worker_threads=workers,
                    num_nodes=num_nodes,
                    total_frames=total_frames,
                    wall_ms=wall_ms,
                    aggregate_fps=fps,
                    delivered=total_deliv,
                    pre_aead_blocked=total_blocked,
                    latency_summary=cls.summarize_latencies(all_lats, payload_bytes),
                )
            )

        return points
