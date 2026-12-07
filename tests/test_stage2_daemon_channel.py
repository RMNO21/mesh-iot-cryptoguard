"""Stage 2 unit and stress tests for isolated mesh daemons and stochastic wireless channels."""

from __future__ import annotations

import os
import pytest

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import MeshIdentityManager
from mesh_iot_cryptoguard.blue_engine.mesh_daemon import (
    HopAckCodec,
    MeshDaemonCluster,
    QuarantineNoticeCodec,
)
from mesh_iot_cryptoguard.models import (
    ChannelModelConfig,
    MeshCipherId,
    TransportMode,
)
from mesh_iot_cryptoguard.red_engine.wireless_channel import MeshDaemonStressHarness


@pytest.mark.parametrize(
    "transport_mode",
    [TransportMode.AF_UNIX_DGRAM, TransportMode.LOOPBACK_UDP],
)
def test_isolated_daemon_cluster_delivery_and_endpoint_isolation(
    transport_mode: TransportMode,
) -> None:
    with MeshDaemonCluster(
        num_nodes=8,
        transport_mode=transport_mode,
        arq_enabled=True,
    ) as cluster:
        if transport_mode == TransportMode.LOOPBACK_UDP:
            for daemon in cluster.daemons.values():
                assert isinstance(daemon.endpoint, tuple)
                assert daemon.endpoint[0] == "127.0.0.1"
        else:
            unix_dir = cluster._unix_dir
            assert unix_dir is not None and os.path.isdir(unix_dir)

        e2e = cluster.setup_e2e_session(1, 8, epoch=1, cipher_id=MeshCipherId.CHACHA20_POLY1305)
        for seq in range(1, 16):
            ok, lat_us = cluster.send_e2e(e2e, seq_num=seq, plaintext=f"daemon-{seq}".encode())
            assert ok
            assert lat_us > 0.0

        assert cluster.daemons[8].defense.telemetry.frames_delivered_e2e == 15

    if transport_mode == TransportMode.AF_UNIX_DGRAM:
        assert cluster._unix_dir is not None
        assert not os.path.exists(cluster._unix_dir)


def test_hop_ack_and_quarantine_notice_cryptographic_authentication() -> None:
    link_key = os.urandom(32)
    ack = HopAckCodec.build_ack(link_key, ack_src=3, ack_dst=2, epoch=1, seq_num=77)
    verified = HopAckCodec.verify_ack(link_key, ack)
    assert verified is not None
    assert verified.ack_src == 3 and verified.seq_num == 77

    tampered = bytearray(ack)
    tampered[-1] ^= 0xFF
    assert HopAckCodec.verify_ack(link_key, bytes(tampered)) is None
    assert HopAckCodec.verify_ack(os.urandom(32), ack) is None

    honest = MeshIdentityManager(8)
    rogue = MeshIdentityManager(99)
    pubs = {8: honest.ed25519_public_bytes}

    valid_notice = QuarantineNoticeCodec.sign_notice(honest, suspect_id=4, timestamp_ns=12345)
    parsed = QuarantineNoticeCodec.verify_notice(valid_notice, pubs)
    assert parsed is not None and parsed.reporter_id == 8 and parsed.suspect_id == 4

    forged_notice = QuarantineNoticeCodec.sign_notice(rogue, suspect_id=2, timestamp_ns=12345)
    assert QuarantineNoticeCodec.verify_notice(forged_notice, pubs) is None


def test_gilbert_elliott_and_csma_arq_recovery_zero_false_positive_quarantine() -> None:
    ch_cfg = ChannelModelConfig(
        mode="gilbert_elliott",
        p_good_to_bad=0.10,
        p_bad_to_good=0.40,
        loss_in_good=0.02,
        loss_in_bad=0.45,
        collision_prob=0.08,
        cca_busy_prob=0.15,
        ack_loss_prob=0.15,
        seed=1337,
    )
    no_arq = MeshDaemonStressHarness.run_stress(
        transport_mode=TransportMode.AF_UNIX_DGRAM,
        num_packets=120,
        arq_enabled=False,
        channel_config=ch_cfg,
    )
    with_arq = MeshDaemonStressHarness.run_stress(
        transport_mode=TransportMode.AF_UNIX_DGRAM,
        num_packets=120,
        arq_enabled=True,
        max_retries=3,
        ack_timeout_s=0.012,
        channel_config=ch_cfg,
    )

    assert no_arq.channel_drops + no_arq.csma_collisions > 0
    assert with_arq.pdr_pct > no_arq.pdr_pct
    assert with_arq.hop_arq_retries > 0
    assert with_arq.pre_aead_replays_blocked > 0
    assert with_arq.false_positive_quarantines == 0
    assert with_arq.quarantined_relays == ()


def test_daemon_cluster_self_healing_quarantine_and_forged_notice_rejection() -> None:
    report = MeshDaemonStressHarness.run_stress(
        transport_mode=TransportMode.LOOPBACK_UDP,
        cipher_id=MeshCipherId.AES_256_GCM,
        num_packets=80,
        arq_enabled=True,
        max_retries=2,
        ack_timeout_s=0.012,
        quarantine_threshold=3,
        channel_config=ChannelModelConfig(mode="bernoulli", bernoulli_loss=0.0, seed=7),
        compromised_relays={4},
        replay_ratio=0.35,
        spoofed_ack_ratio=0.25,
        forged_quarantine_count=10,
    )

    assert 4 in report.quarantined_relays
    assert report.false_positive_quarantines == 0
    assert report.quarantine_notices_verified >= 1
    assert report.quarantine_notices_forged_rejected == 10
    assert report.spoofed_acks_rejected > 0
    assert report.pre_aead_replays_blocked > 0
    # After Relay 4 is quarantined at packet ~3, backup path restores >= 90% delivery
    assert report.pdr_pct >= 90.0


def test_concurrent_loopback_udp_daemon_stress() -> None:
    report = MeshDaemonStressHarness.run_stress(
        transport_mode=TransportMode.LOOPBACK_UDP,
        cipher_id=MeshCipherId.CHACHA20_POLY1305,
        num_packets=100,
        payload_size=256,
        arq_enabled=True,
        max_retries=2,
        ack_timeout_s=0.015,
        channel_config=ChannelModelConfig(mode="bernoulli", bernoulli_loss=0.0, seed=99),
        concurrency=4,
    )
    assert report.delivered == 100
    assert report.pdr_pct == 100.0
    assert report.false_positive_quarantines == 0
