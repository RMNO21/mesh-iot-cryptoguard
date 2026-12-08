"""Stage 3 unit and integration tests for X25519 key-evolving epochs, FS/PCS, and node revocation."""

from __future__ import annotations

import os
import struct
import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import (
    DualLayerMeshCodec,
    MeshIdentityManager,
    validate_x25519_public_bytes,
    x25519_dh_checked,
)
from mesh_iot_cryptoguard.blue_engine.mesh_epochs import (
    EpochRekeyCodec,
    GroupRekeyDistributor,
    KeyEvolvingEpochSchedule,
    NodeRevocationCodec,
    NodeRevocationList,
)
from mesh_iot_cryptoguard.blue_engine.mesh_guard import MeshDefenseNode, SybilJoinLimiter
from mesh_iot_cryptoguard.models import (
    DropReason,
    JoinRequest,
    MeshCipherId,
    NodeRevocationNotice,
    TransportMode,
)
from mesh_iot_cryptoguard.red_engine.epoch_adversary import (
    EpochCompromiseAuditHarness,
    EpochDaemonStressHarness,
    RFC7748SmallSubgroupVectors,
)


def test_rfc7748_small_subgroup_torsion_rejection() -> None:
    vectors = RFC7748SmallSubgroupVectors.build_vectors()
    assert len(vectors) == 14
    sk = X25519PrivateKey.generate()
    ident = MeshIdentityManager(1)
    for vec in vectors:
        with pytest.raises(ValueError):
            validate_x25519_public_bytes(vec)
        with pytest.raises(ValueError):
            x25519_dh_checked(sk, vec)
        with pytest.raises(ValueError):
            ident.derive_pairwise_link_key(2, vec)
        with pytest.raises(ValueError):
            EpochRekeyCodec.sign_rekey(ident, new_epoch=2, ephemeral_x25519_pub=vec)


def test_epoch_compromise_forward_secrecy_pcs_and_revocation_audit() -> None:
    res = EpochCompromiseAuditHarness.run_audit(frames_per_epoch=60)
    assert res.torsion_vectors_rejected == res.torsion_vectors_total == 14
    assert res.fs_past_frames_blocked == res.fs_past_frames_total == 60
    assert res.sym_compromised_frames_exposed == 60
    assert res.pcs_future_frames_blocked == res.pcs_future_frames_total == 60
    assert res.revoked_node_excluded_from_envelopes is True
    assert res.revoked_frames_dropped_pre_aead == 20


def test_group_rekey_distributor_and_pairwise_epoch_link_keys() -> None:
    coord = MeshIdentityManager(1)
    honest = MeshIdentityManager(2)
    revoked = MeshIdentityManager(4)
    nrl = NodeRevocationList({1: coord.ed25519_public_bytes})
    nrl.revoke_local(4, effective_epoch=2, crl_seq=1)

    dist = GroupRekeyDistributor(
        coordinator_identity=coord,
        revocation_list=nrl,
        member_x25519_pubs={
            1: coord.x25519_public_bytes,
            2: honest.x25519_public_bytes,
            4: revoked.x25519_public_bytes,
        },
    )
    notice_bytes, secret, envelopes = dist.issue_group_rekey(new_epoch=2)
    assert 1 in envelopes and 2 in envelopes
    assert 4 not in envelopes

    verified_notice = EpochRekeyCodec.verify_rekey(notice_bytes, {1: coord.ed25519_public_bytes})
    assert verified_notice is not None and verified_notice.new_epoch == 2

    unwrapped = GroupRekeyDistributor.unwrap_envelope(
        envelopes[2], coordinator_id=1, member_x25519_sk=honest.x25519_private_key
    )
    assert unwrapped == secret

    # Pairwise epoch-scoped Hop-Link key derivation
    sk_a = X25519PrivateKey.generate()
    sk_b = X25519PrivateKey.generate()
    pub_a = sk_a.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_b = sk_b.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    k_ab = KeyEvolvingEpochSchedule.derive_pairwise_epoch_link_key(1, 2, sk_a, pub_b, epoch=2)
    k_ba = KeyEvolvingEpochSchedule.derive_pairwise_epoch_link_key(2, 1, sk_b, pub_a, epoch=2)
    assert k_ab == k_ba and len(k_ab) == 32


def test_node_revocation_crl_monotonicity_and_pre_aead_guards() -> None:
    coord = MeshIdentityManager(1)
    rogue_issuer = MeshIdentityManager(99)
    nrl = NodeRevocationList({1: coord.ed25519_public_bytes})

    raw_crl2 = NodeRevocationCodec.sign_revocation(coord, revoked_node_id=4, effective_epoch=2, crl_seq=2)
    raw_crl1 = NodeRevocationCodec.sign_revocation(coord, revoked_node_id=5, effective_epoch=2, crl_seq=1)
    raw_forged = NodeRevocationCodec.sign_revocation(rogue_issuer, revoked_node_id=2, effective_epoch=2, crl_seq=3)

    assert nrl.verify_and_apply_raw(raw_crl2) is not None
    assert nrl.is_revoked(4)
    # Rollback CRL sequence must be rejected
    assert nrl.verify_and_apply_raw(raw_crl1) is None
    assert not nrl.is_revoked(5)
    # Untrusted signer must be rejected
    assert nrl.verify_and_apply_raw(raw_forged) is None
    assert not nrl.is_revoked(2)

    # SybilJoinLimiter blocks revoked node pre-Ed25519
    limiter = SybilJoinLimiter(os.urandom(32))
    revoked_ident = MeshIdentityManager(4)
    nonce = os.urandom(16)
    cookie = limiter.issue_cookie(4, revoked_ident.ed25519_public_bytes, nonce)
    sig = revoked_ident.sign_identity(struct.pack("!I", 4) + nonce + cookie)
    req = JoinRequest(
        node_id=4,
        ed25519_pub=revoked_ident.ed25519_public_bytes,
        nonce=nonce,
        cookie=cookie,
        signature=sig,
    )
    adm = limiter.verify_join(
        req,
        trusted_pub_lookup=lambda nid: revoked_ident.ed25519_public_bytes if nid == 4 else None,
        revocation_list=nrl,
    )
    assert not adm.accepted and adm.reason == DropReason.REVOKED_NODE and not adm.ed25519_invoked

    # MeshDefenseNode rejects stale epochs pre-AEAD after purge
    sched = KeyEvolvingEpochSchedule(initial_epoch=1, retain_grace_epochs=0)
    mat_e1 = sched.derive_e2e_material(1, 8, epoch=1, cipher_id=MeshCipherId.AES_256_GCM)
    node = MeshDefenseNode(8, revocation_list=nrl, min_active_epoch=1)
    link_key = os.urandom(32)
    node.install_link_key(3, link_key)
    node.install_e2e_material(mat_e1)
    assert node.purge_epochs_below(2) == 1
    stale_frame = DualLayerMeshCodec.seal_frame(
        mat_e1, seq_num=1, prev_hop=3, next_hop=8, hop_count=1, ttl=8, plaintext=b"old", link_key=link_key
    )
    dec = node.process_frame(stale_frame)
    assert not dec.accepted and dec.reason == DropReason.STALE_EPOCH_KEY and not dec.e2e_aead_invoked


@pytest.mark.parametrize(
    "transport_mode",
    [TransportMode.AF_UNIX_DGRAM, TransportMode.LOOPBACK_UDP],
)
def test_daemon_cluster_live_epoch_rotation_and_revocation(
    transport_mode: TransportMode,
) -> None:
    report = EpochDaemonStressHarness.run_epoch_stress(
        transport_mode=transport_mode,
        packets_per_epoch=40,
        forged_rekey_count=10,
        forged_revocation_count=10,
        stale_replay_count=20,
        revoked_node_probe_count=15,
    )
    assert report.delivered == report.total_sent == 120
    assert report.pdr_pct == 100.0
    assert report.epochs_traversed == (1, 2, 3)
    assert report.rekey_notices_forged_rejected == 10
    assert report.revocation_notices_forged_rejected == 10
    assert report.stale_epoch_frames_blocked == 20
    assert report.revoked_frames_blocked == 15
    assert report.rekey_notices_verified >= 14
    assert report.revocation_notices_verified >= 7
