"""Unit and adversarial validation suite for Mesh-IoT-CryptoGuard Stage 1."""

from __future__ import annotations

import os
import pytest

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import (
    DualLayerMeshCodec,
    MeshIdentityManager,
)
from mesh_iot_cryptoguard.blue_engine.mesh_guard import SybilJoinLimiter
from mesh_iot_cryptoguard.models import DropReason, MeshCipherId
from mesh_iot_cryptoguard.red_engine.mesh_adversary import (
    MeshAdversaryEngine,
    MeshTopologySimulator,
)


@pytest.mark.parametrize(
    "cipher_id",
    [
        MeshCipherId.AES_128_CCM,
        MeshCipherId.AES_256_GCM,
        MeshCipherId.CHACHA20_POLY1305,
    ],
)
def test_multihop_dual_layer_e2e_delivery_and_relay_opacity(cipher_id: MeshCipherId) -> None:
    sim = MeshTopologySimulator(num_nodes=8, cipher_id=cipher_id)
    e2e = sim.setup_e2e_session(src_id=1, dst_id=8, epoch=1)
    payload = b"iot-telemetry:temp=23.4C;battery=3.29V"

    captured_relay_frames = []

    def inspect_hook(relay_id: int, frame: bytes) -> bytes:
        captured_relay_frames.append((relay_id, frame))
        # Intermediate relay must never have E2E key material
        assert (1, 1) not in sim.nodes[relay_id].e2e_keys
        assert b"temp=23.4C" not in frame
        return frame

    decision, path = sim.send_multihop(e2e, seq_num=1, plaintext=payload, relay_hook=inspect_hook)
    assert decision.accepted
    assert decision.reason == DropReason.ACCEPTED
    assert decision.plaintext == payload
    assert path == [1, 2, 3, 4, 8]
    assert len(captured_relay_frames) == 3


def test_hop_spoof_and_ttl_reset_rejected_pre_e2e_aead() -> None:
    sim = MeshTopologySimulator(num_nodes=8, cipher_id=MeshCipherId.CHACHA20_POLY1305)
    e2e = sim.setup_e2e_session(src_id=1, dst_id=8, epoch=1)

    def spoof_hook(relay_id: int, frame: bytes) -> bytes:
        if relay_id == 2:
            return MeshAdversaryEngine.mutate_hop_spoof(frame, forged_hop_count=0, forged_ttl=255)
        return frame

    decision, _ = sim.send_multihop(e2e, seq_num=42, plaintext=b"sensor-ping", relay_hook=spoof_hook)
    assert not decision.accepted
    assert decision.reason in (DropReason.HOP_LIMIT_EXCEEDED, DropReason.HOP_LINK_MAC_INVALID)
    assert not decision.e2e_aead_invoked
    assert sim.nodes[8].telemetry.e2e_aead_invocations == 0


def test_replay_storm_blocked_pre_aead_by_bounded_dedup_cache() -> None:
    sim = MeshTopologySimulator(num_nodes=8, cipher_id=MeshCipherId.AES_256_GCM)
    e2e = sim.setup_e2e_session(src_id=1, dst_id=8, epoch=1)
    dst_node = sim.nodes[8]
    link_4_8 = sim.nodes[4].link_keys[8]

    legit_frames = [
        DualLayerMeshCodec.seal_frame(
            e2e_material=e2e,
            seq_num=i,
            prev_hop=4,
            next_hop=8,
            hop_count=4,
            ttl=8,
            plaintext=f"pkt-{i}".encode(),
            link_key=link_4_8,
        )
        for i in range(1, 201)
    ]
    storm, n_legit, n_replay = MeshAdversaryEngine.build_replay_storm(
        legit_frames, replay_ratio=0.80, seed=7
    )

    accepted = 0
    for frame, _is_rep in storm:
        dec = dst_node.process_frame(frame)
        if dec.accepted:
            accepted += 1

    assert accepted == n_legit
    assert dst_node.telemetry.e2e_aead_invocations == n_legit
    assert dst_node.telemetry.dropped_pre_aead_loop == n_replay


def test_sybil_join_flood_blocked_pre_ed25519() -> None:
    identities = {nid: MeshIdentityManager(nid) for nid in range(1, 17)}
    pub_registry = {nid: ident.ed25519_public_bytes for nid, ident in identities.items()}
    limiter = SybilJoinLimiter(cookie_secret=os.urandom(32), burst=16.0, refill_per_sec=100.0)

    requests, n_valid, n_sybil = MeshAdversaryEngine.build_sybil_join_flood(
        limiter=limiter,
        valid_identities=identities,
        total_requests=200,
        flood_ratio=0.85,
        seed=11,
    )
    accepted_valid = 0
    blocked_pre_sig = 0
    ed25519_calls = 0

    for req, is_sybil in requests:
        dec = limiter.verify_join(req, lambda nid: pub_registry.get(nid))
        if dec.ed25519_invoked:
            ed25519_calls += 1
        if not is_sybil and dec.accepted:
            accepted_valid += 1
        if is_sybil and not dec.accepted and not dec.ed25519_invoked:
            blocked_pre_sig += 1

    assert accepted_valid == n_valid
    assert blocked_pre_sig == n_sybil
    assert ed25519_calls == n_valid


def test_rogue_relay_quarantine_and_self_healing_reroute() -> None:
    sim = MeshTopologySimulator(
        num_nodes=8, cipher_id=MeshCipherId.CHACHA20_POLY1305, quarantine_threshold=3
    )
    e2e = sim.setup_e2e_session(src_id=1, dst_id=8, epoch=1)
    link_4_8 = sim.nodes[4].link_keys[8]

    # Compromised relay 4 mutates E2E ciphertext and re-signs its valid Hop-Link MAC
    def rogue_relay_4(relay_id: int, frame: bytes) -> bytes:
        if relay_id == 4:
            return MeshAdversaryEngine.mutate_payload_with_valid_hop_mac(frame, link_4_8)
        return frame

    for seq in range(1, 4):
        dec, path = sim.send_multihop(
            e2e, seq_num=seq, plaintext=f"probe-{seq}".encode(), relay_hook=rogue_relay_4
        )
        assert not dec.accepted
        assert dec.reason == DropReason.E2E_AEAD_TAG_INVALID
        assert 4 in path

    assert sim.nodes[8].trust.is_quarantined(4)
    # Next transmission automatically reroutes around quarantined relay 4 via backup path
    healed_dec, healed_path = sim.send_multihop(
        e2e, seq_num=4, plaintext=b"post-heal-telemetry", relay_hook=rogue_relay_4
    )
    assert healed_dec.accepted
    assert healed_dec.plaintext == b"post-heal-telemetry"
    assert 4 not in healed_path


def test_isolated_unix_dgram_multihop_ipc_delivery() -> None:
    sim = MeshTopologySimulator(num_nodes=8, cipher_id=MeshCipherId.AES_128_CCM)
    e2e = sim.setup_e2e_session(src_id=1, dst_id=8, epoch=1)
    payload = b"af-unix-dgram-coap-sensor-report"
    dec = sim.send_over_unix_dgram_chain(e2e, seq_num=99, plaintext=payload)
    assert dec.accepted
    assert dec.plaintext == payload
    assert dec.hop_mac_verified
    assert dec.e2e_aead_invoked
