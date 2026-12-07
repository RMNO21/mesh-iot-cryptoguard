"""
Red Engine Stage 2: Stochastic Wireless Channel Simulator & Multi-Hop Daemon Stress Harness.

Models:
  - Gilbert-Elliott 2-state burst fading loss (G/B Markov chain) & Bernoulli loss
  - IEEE 802.15.4 unslotted CSMA/CA exponential backoff + hidden-node collisions
  - Stochastic propagation/MAC jitter & Hop-ACK loss
  - Live socket-level adversarial fault injection (compromised relay tampering,
    replay storms, spoofed Hop-ACKs, and forged Ed25519 QuarantineNotices)
"""

from __future__ import annotations

import os
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Set, Tuple

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import MeshIdentityManager
from mesh_iot_cryptoguard.blue_engine.mesh_daemon import (
    HopAckCodec,
    MeshDaemonCluster,
    QuarantineNoticeCodec,
)
from mesh_iot_cryptoguard.models import (
    HOP_ACK_STRUCT,
    ChannelModelConfig,
    DaemonStressReport,
    HopAckFrame,
    MeshCipherId,
    TransportMode,
)
from mesh_iot_cryptoguard.red_engine.mesh_adversary import MeshAdversaryEngine


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


class StochasticWirelessChannel:
    """Thread-safe stochastic wireless link model with CSMA/CA contention and burst fades."""

    def __init__(self, config: ChannelModelConfig) -> None:
        self.config = config
        self._rng = random.Random(config.seed)
        self._lock = threading.Lock()
        self._bad_state: Dict[Tuple[int, int], bool] = {}

        # Channel telemetry
        self.tx_attempts: int = 0
        self.channel_drops: int = 0
        self.csma_collisions: int = 0
        self.csma_backoffs: int = 0
        self.ack_drops: int = 0
        self.simulated_airtime_backoff_us: float = 0.0

    def evaluate_tx(self, u: int, v: int, is_ack: bool = False) -> Tuple[bool, float]:
        """Evaluate whether a frame survives wireless contention/loss and return delay in us."""
        cfg = self.config
        with self._lock:
            if is_ack:
                if cfg.ack_loss_prob > 0.0 and self._rng.random() < cfg.ack_loss_prob:
                    self.ack_drops += 1
                    return False, 0.0
                return True, 0.0

            self.tx_attempts += 1
            airtime_us = 0.0

            # IEEE 802.15.4 unslotted CSMA/CA exponential backoff + CCA contention
            if cfg.cca_busy_prob > 0.0 or cfg.collision_prob > 0.0:
                cca_clear = False
                for nb in range(cfg.mac_max_csma_backoffs + 1):
                    be = min(cfg.mac_max_be, cfg.mac_min_be + nb)
                    slots = self._rng.randint(0, (1 << be) - 1)
                    airtime_us += slots * cfg.unit_backoff_us
                    self.csma_backoffs += 1
                    if cfg.cca_busy_prob <= 0.0 or self._rng.random() >= cfg.cca_busy_prob:
                        cca_clear = True
                        break
                self.simulated_airtime_backoff_us += airtime_us
                if not cca_clear:
                    self.csma_collisions += 1
                    return False, airtime_us

            # Hidden-node collision on the wireless medium
            if cfg.collision_prob > 0.0 and self._rng.random() < cfg.collision_prob:
                self.csma_collisions += 1
                return False, airtime_us

            # Gilbert-Elliott burst fade or i.i.d. Bernoulli frame loss
            if cfg.mode == "bernoulli":
                if cfg.bernoulli_loss > 0.0 and self._rng.random() < cfg.bernoulli_loss:
                    self.channel_drops += 1
                    return False, airtime_us
            else:
                link_key = (min(u, v), max(u, v))
                in_bad = self._bad_state.get(link_key, False)
                if not in_bad:
                    if self._rng.random() < cfg.p_good_to_bad:
                        in_bad = True
                else:
                    if self._rng.random() < cfg.p_bad_to_good:
                        in_bad = False
                self._bad_state[link_key] = in_bad
                drop_p = cfg.loss_in_bad if in_bad else cfg.loss_in_good
                if drop_p > 0.0 and self._rng.random() < drop_p:
                    self.channel_drops += 1
                    return False, airtime_us

            jitter_us = 0.0
            if cfg.jitter_mean_us > 0.0 or cfg.jitter_std_us > 0.0:
                jitter_us = max(0.0, self._rng.gauss(cfg.jitter_mean_us, cfg.jitter_std_us))
                self.simulated_airtime_backoff_us += jitter_us

            return True, airtime_us + jitter_us


class MeshDaemonStressHarness:
    """
    Executes isolated AF_UNIX / 127.0.0.1 loopback multi-hop mesh daemon stress
    runs under Gilbert-Elliott fades, CSMA/CA collisions, and active attacks.
    """

    @staticmethod
    def run_stress(
        transport_mode: TransportMode = TransportMode.AF_UNIX_DGRAM,
        cipher_id: MeshCipherId = MeshCipherId.CHACHA20_POLY1305,
        num_nodes: int = 8,
        num_packets: int = 200,
        payload_size: int = 256,
        arq_enabled: bool = True,
        max_retries: int = 2,
        ack_timeout_s: float = 0.015,
        quarantine_threshold: int = 3,
        channel_config: Optional[ChannelModelConfig] = None,
        compromised_relays: Optional[Set[int]] = None,
        replay_ratio: float = 0.0,
        spoofed_ack_ratio: float = 0.0,
        forged_quarantine_count: int = 0,
        concurrency: int = 1,
        send_timeout_s: float = 0.25,
    ) -> DaemonStressReport:
        cfg = channel_config or ChannelModelConfig()
        channel = StochasticWirelessChannel(cfg)
        rogue_set = set(compromised_relays or ())
        inject_rng = random.Random(cfg.seed + 101)
        inject_lock = threading.Lock()
        captured_frames: List[Tuple[int, bytes, Callable[[bytes], None]]] = []

        cluster_ref: Dict[str, MeshDaemonCluster] = {}

        def wire_hook(
            src_hop: int, dst_hop: int, payload: bytes, raw_send: Callable[[bytes], None]
        ) -> None:
            is_ack = len(payload) == HOP_ACK_STRUCT.size
            ok, delay_us = channel.evaluate_tx(src_hop, dst_hop, is_ack=is_ack)
            if not ok:
                return
            if cfg.apply_real_delay and delay_us > 0.0:
                time.sleep(min(delay_us / 1e6, 0.002))

            out_payload = payload
            if not is_ack and src_hop in rogue_set:
                cluster = cluster_ref.get("c")
                if cluster is not None:
                    link_key = cluster.daemons[src_hop].defense.link_keys.get(dst_hop)
                    if link_key is not None:
                        out_payload = MeshAdversaryEngine.mutate_payload_with_valid_hop_mac(
                            payload, link_key
                        )

            raw_send(out_payload)

            if not is_ack:
                with inject_lock:
                    if spoofed_ack_ratio > 0.0 and inject_rng.random() < spoofed_ack_ratio:
                        forged_ack = HopAckFrame(
                            ack_src=dst_hop,
                            ack_dst=src_hop,
                            epoch=1,
                            seq_num=1,
                            mac=os.urandom(16),
                        ).pack()
                        cluster = cluster_ref.get("c")
                        if cluster is not None:
                            cluster.daemons[dst_hop]._raw_sendto(src_hop, forged_ack)

                    if replay_ratio > 0.0:
                        if len(captured_frames) < 64:
                            captured_frames.append((src_hop, out_payload, raw_send))
                        if captured_frames and inject_rng.random() < replay_ratio:
                            _, rep_frame, rep_send = inject_rng.choice(captured_frames)
                            rep_send(rep_frame)

        latencies_us: List[float] = []
        delivered_count = 0
        payload = os.urandom(payload_size)

        with MeshDaemonCluster(
            num_nodes=num_nodes,
            transport_mode=transport_mode,
            arq_enabled=arq_enabled,
            max_retries=max_retries,
            ack_timeout_s=ack_timeout_s,
            quarantine_threshold=quarantine_threshold,
            wire_tx_hook=wire_hook,
        ) as cluster:
            cluster_ref["c"] = cluster
            e2e = cluster.setup_e2e_session(1, num_nodes, epoch=1, cipher_id=cipher_id)

            # Inject forged QuarantineNotices from an untrusted identity prior to traffic
            if forged_quarantine_count > 0:
                rogue_ident = MeshIdentityManager(999)
                for _ in range(forged_quarantine_count):
                    forged = QuarantineNoticeCodec.sign_notice(rogue_ident, suspect_id=2)
                    cluster.daemons[1].sock.sendto(forged, cluster.daemons[1].endpoint)

            t0_ns = time.perf_counter_ns()
            if concurrency <= 1:
                for seq in range(1, num_packets + 1):
                    ok, lat = cluster.send_e2e(
                        e2e, seq_num=seq, plaintext=payload, timeout_s=send_timeout_s
                    )
                    if ok:
                        delivered_count += 1
                        latencies_us.append(lat)
            else:
                def _worker(seq: int) -> Tuple[bool, float]:
                    return cluster.send_e2e(
                        e2e, seq_num=seq, plaintext=payload, timeout_s=send_timeout_s
                    )

                with ThreadPoolExecutor(max_workers=concurrency) as pool:
                    for ok, lat in pool.map(_worker, range(1, num_packets + 1)):
                        if ok:
                            delivered_count += 1
                            latencies_us.append(lat)

            # Allow any queued asynchronous quarantine/replay frames to settle briefly
            time.sleep(0.01)
            t1_ns = time.perf_counter_ns()
            counters = cluster.aggregate_counters()

        wall_ms = (t1_ns - t0_ns) / 1e6
        throughput_fps = (delivered_count / (wall_ms / 1000.0)) if wall_ms > 0 else 0.0
        sorted_lat = sorted(latencies_us)
        q_set = set(counters["quarantined_relays"])
        false_positives = len(q_set - rogue_set)

        return DaemonStressReport(
            transport_mode=transport_mode.value,
            arq_enabled=arq_enabled,
            total_sent=num_packets,
            delivered=delivered_count,
            pdr_pct=(delivered_count / num_packets) * 100.0 if num_packets else 0.0,
            hop_arq_retries=counters["hop_arq_retries"],
            ack_timeouts=counters["ack_timeouts"],
            spoofed_acks_rejected=counters["spoofed_acks_rejected"],
            channel_drops=channel.channel_drops,
            csma_collisions=channel.csma_collisions,
            csma_backoffs=channel.csma_backoffs,
            simulated_airtime_backoff_us=round(channel.simulated_airtime_backoff_us, 2),
            pre_aead_replays_blocked=counters["pre_aead_replays_blocked"],
            quarantined_relays=counters["quarantined_relays"],
            quarantine_notices_verified=counters["quarantine_notices_verified"],
            quarantine_notices_forged_rejected=counters["quarantine_notices_forged_rejected"],
            false_positive_quarantines=false_positives,
            wall_ms=round(wall_ms, 2),
            throughput_fps=round(throughput_fps, 1),
            latency_p50_us=round(_percentile(sorted_lat, 50.0), 2),
            latency_p95_us=round(_percentile(sorted_lat, 95.0), 2),
            latency_p99_us=round(_percentile(sorted_lat, 99.0), 2),
        )
