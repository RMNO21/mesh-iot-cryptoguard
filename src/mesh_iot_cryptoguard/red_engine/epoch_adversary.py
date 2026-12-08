"""
Red Engine Stage 3: Key-Evolution Protocol Verification & Revocation Stress Harness.

Provides strictly isolated cryptographic verification vectors and daemon stress tests:
  1. RFC 7748 Section 6.1 small-subgroup / torsion-point X25519 key probes
  2. EpochCompromiseAuditHarness: empirical Forward Secrecy (FS), Post-Compromise
     Security (PCS), and revocation-exclusion verification
  3. EpochDaemonStressHarness: live AF_UNIX / 127.0.0.1 loopback UDP multi-epoch
     rekeying, node revocation, forged control rejection, and stale-epoch replay testing
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Dict, List, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import (
    DualLayerMeshCodec,
    MeshIdentityManager,
    x25519_dh_checked,
)
from mesh_iot_cryptoguard.blue_engine.mesh_daemon import MeshDaemonCluster
from mesh_iot_cryptoguard.blue_engine.mesh_epochs import (
    EpochRekeyCodec,
    GroupRekeyDistributor,
    KeyEvolvingEpochSchedule,
    NodeRevocationCodec,
    NodeRevocationList,
)
from mesh_iot_cryptoguard.blue_engine.mesh_guard import MeshDefenseNode
from mesh_iot_cryptoguard.models import (
    DropReason,
    EpochStressReport,
    MeshCipherId,
    TransportMode,
)


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


class RFC7748SmallSubgroupVectors:
    """Canonical RFC 7748 Section 6.1 Curve25519 torsion-point vectors (14 probes)."""

    @staticmethod
    def build_vectors() -> List[bytes]:
        canonical = [
            b"\x00" * 32,
            b"\x01" + b"\x00" * 31,
            bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224e3dd08f5730"),
            bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ]
        vectors: List[bytes] = []
        for pt in canonical:
            vectors.append(pt)
            high_bit = bytearray(pt)
            high_bit[31] |= 0x80
            vectors.append(bytes(high_bit))
        return vectors


@dataclass(frozen=True)
class EpochAuditResult:
    """Empirical outcomes from Forward Secrecy, PCS, and revocation-exclusion audits."""

    fs_past_frames_blocked: int
    fs_past_frames_total: int
    sym_compromised_frames_exposed: int
    pcs_future_frames_blocked: int
    pcs_future_frames_total: int
    revoked_node_excluded_from_envelopes: bool
    revoked_frames_dropped_pre_aead: int
    torsion_vectors_rejected: int
    torsion_vectors_total: int


class EpochCompromiseAuditHarness:
    """
    Audits Forward Secrecy (FS), Post-Compromise Security (PCS), RFC 7748 torsion
    rejection, and group-rekey exclusion under controlled epoch state capture.
    """

    @staticmethod
    def run_audit(
        frames_per_epoch: int = 100,
        cipher_id: MeshCipherId = MeshCipherId.CHACHA20_POLY1305,
    ) -> EpochAuditResult:
        src_id, dst_id = 1, 8
        link_key = os.urandom(32)

        # 1. Torsion-point rejection audit
        torsion_vectors = RFC7748SmallSubgroupVectors.build_vectors()
        local_sk = X25519PrivateKey.generate()
        torsion_rejected = 0
        for vec in torsion_vectors:
            try:
                x25519_dh_checked(local_sk, vec)
            except ValueError:
                torsion_rejected += 1

        # 2. Seal Epoch 1 frames before compromise
        sched = KeyEvolvingEpochSchedule(initial_epoch=1, retain_grace_epochs=0)
        mat_e1 = sched.derive_e2e_material(src_id, dst_id, epoch=1, cipher_id=cipher_id)
        e1_frames = [
            DualLayerMeshCodec.seal_frame(
                mat_e1, seq_num=i, prev_hop=src_id, next_hop=dst_id, hop_count=1, ttl=8,
                plaintext=f"e1-{i}".encode(), link_key=link_key,
            )
            for i in range(1, frames_per_epoch + 1)
        ]

        # 3. Advance to Epoch 2 and capture node state (simulated passive state capture)
        e2 = sched.advance_symmetric_epoch()
        assert e2 == 2
        _, leaked_ck_e2, leaked_secrets_e2 = sched.snapshot_state()

        # Forward Secrecy check: Epoch 2 leaked state must not decrypt Epoch 1 frames
        fs_blocked = 0
        for f in e1_frames:
            if 1 in leaked_secrets_e2:
                continue
            # Attempt opening with Epoch 2 secret instead
            wrong_mat = MeshIdentityManager.derive_e2e_material(
                leaked_secrets_e2[2], src_id, dst_id, epoch=1, cipher_id=cipher_id
            )
            try:
                DualLayerMeshCodec.open_e2e(wrong_mat, f)
            except InvalidTag:
                fs_blocked += 1

        # 4. Advance to Epoch 3 symmetrically (shows chaining-key exposure affects sym step)
        e3 = sched.advance_symmetric_epoch()
        assert e3 == 3
        mat_e3 = sched.derive_e2e_material(src_id, dst_id, epoch=3, cipher_id=cipher_id)
        e3_frames = [
            DualLayerMeshCodec.seal_frame(
                mat_e3, seq_num=i, prev_hop=src_id, next_hop=dst_id, hop_count=1, ttl=8,
                plaintext=f"e3-{i}".encode(), link_key=link_key,
            )
            for i in range(1, frames_per_epoch + 1)
        ]
        # Adversary derives Epoch 3 using captured Epoch 2 chaining key
        adv_okm_e3 = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=leaked_ck_e2,
            info=f"mesh-sym-epoch-v2:{e3}".encode("ascii"),
        ).derive(leaked_ck_e2)
        adv_mat_e3 = MeshIdentityManager.derive_e2e_material(
            adv_okm_e3[:32], src_id, dst_id, epoch=3, cipher_id=cipher_id
        )
        sym_exposed = 0
        for f in e3_frames:
            try:
                DualLayerMeshCodec.open_e2e(adv_mat_e3, f)
                sym_exposed += 1
            except InvalidTag:
                pass

        # 5. Advance to Epoch 4 via X25519 Ephemeral PCS Ratchet (heals compromise)
        peer_eph_sk = X25519PrivateKey.generate()
        peer_eph_pub = peer_eph_sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        e4, _ = sched.advance_pcs_epoch(peer_eph_pub)
        assert e4 == 4
        mat_e4 = sched.derive_e2e_material(src_id, dst_id, epoch=4, cipher_id=cipher_id)
        e4_frames = [
            DualLayerMeshCodec.seal_frame(
                mat_e4, seq_num=i, prev_hop=src_id, next_hop=dst_id, hop_count=1, ttl=8,
                plaintext=f"e4-{i}".encode(), link_key=link_key,
            )
            for i in range(1, frames_per_epoch + 1)
        ]
        # Adversary with Epoch 3 chaining key guesses with zero ECDH entropy -> fails
        adv_ck_e3 = adv_okm_e3[32:]
        adv_guess_e4 = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=adv_ck_e3,
            info=f"mesh-pcs-epoch-v2:{e4}".encode("ascii"),
        ).derive(b"\x00" * 32)
        adv_mat_e4 = MeshIdentityManager.derive_e2e_material(
            adv_guess_e4[:32], src_id, dst_id, epoch=4, cipher_id=cipher_id
        )
        pcs_blocked = 0
        for f in e4_frames:
            try:
                DualLayerMeshCodec.open_e2e(adv_mat_e4, f)
            except InvalidTag:
                pcs_blocked += 1

        # 6. Revocation exclusion audit
        coord = MeshIdentityManager(1)
        member_dst = MeshIdentityManager(8)
        revoked_relay = MeshIdentityManager(4)
        nrl = NodeRevocationList({1: coord.ed25519_public_bytes})
        nrl.revoke_local(node_id=4, effective_epoch=5, crl_seq=1)
        dist = GroupRekeyDistributor(
            coordinator_identity=coord,
            revocation_list=nrl,
            member_x25519_pubs={
                1: coord.x25519_public_bytes,
                4: revoked_relay.x25519_public_bytes,
                8: member_dst.x25519_public_bytes,
            },
        )
        _, _, envelopes = dist.issue_group_rekey(new_epoch=5)
        excluded = 4 not in envelopes and 8 in envelopes

        # Verify MeshDefenseNode drops frames via/from revoked node 4 pre-AEAD
        dst_node = MeshDefenseNode(dst_id, revocation_list=nrl, min_active_epoch=5)
        link_48 = revoked_relay.derive_pairwise_link_key(8, member_dst.x25519_public_bytes)
        dst_node.install_link_key(4, link_48)
        rev_drops = 0
        for i in range(1, 21):
            forged_via_4 = DualLayerMeshCodec.seal_frame(
                mat_e4, seq_num=i, prev_hop=4, next_hop=8, hop_count=2, ttl=8,
                plaintext=b"revoked", link_key=link_48,
            )
            dec = dst_node.process_frame(forged_via_4)
            if not dec.accepted and dec.reason == DropReason.REVOKED_NODE and not dec.e2e_aead_invoked:
                rev_drops += 1

        return EpochAuditResult(
            fs_past_frames_blocked=fs_blocked,
            fs_past_frames_total=frames_per_epoch,
            sym_compromised_frames_exposed=sym_exposed,
            pcs_future_frames_blocked=pcs_blocked,
            pcs_future_frames_total=frames_per_epoch,
            revoked_node_excluded_from_envelopes=excluded,
            revoked_frames_dropped_pre_aead=rev_drops,
            torsion_vectors_rejected=torsion_rejected,
            torsion_vectors_total=len(torsion_vectors),
        )


class EpochDaemonStressHarness:
    """
    Executes multi-epoch live daemon rotation, mid-flight node revocation,
    forged control injection, and stale-epoch replay filtering over isolated sockets.
    """

    @staticmethod
    def run_epoch_stress(
        transport_mode: TransportMode = TransportMode.AF_UNIX_DGRAM,
        cipher_id: MeshCipherId = MeshCipherId.CHACHA20_POLY1305,
        packets_per_epoch: int = 80,
        payload_size: int = 256,
        revoked_relay_id: int = 4,
        forged_rekey_count: int = 15,
        forged_revocation_count: int = 15,
        stale_replay_count: int = 30,
        revoked_node_probe_count: int = 20,
    ) -> EpochStressReport:
        payload = b"M" * payload_size
        latencies_us: List[float] = []
        delivered = 0
        seq_counter = 0
        epochs_seen: List[int] = [1]

        with MeshDaemonCluster(
            num_nodes=8,
            transport_mode=transport_mode,
            arq_enabled=True,
            max_retries=2,
            ack_timeout_s=0.015,
            retain_grace_epochs=0,
        ) as cluster:
            rogue_signer = MeshIdentityManager(99)
            mat_e1 = cluster.setup_e2e_session(1, 8, epoch=1, cipher_id=cipher_id)
            t0_ns = time.monotonic_ns()

            # Epoch 1 traffic (records sample frame for stale-epoch replay test)
            sample_e1_frame: bytes | None = None
            for _ in range(packets_per_epoch):
                seq_counter += 1
                if sample_e1_frame is None:
                    first_hop = cluster._resolve_next_hop(1, 8)
                    assert first_hop is not None
                    sample_e1_frame = DualLayerMeshCodec.seal_frame(
                        mat_e1, seq_counter, 1, first_hop, 1, 12, payload,
                        cluster.daemons[1].defense.link_keys[first_hop],
                    )
                ok, lat = cluster.send_e2e(mat_e1, seq_counter, payload, timeout_s=0.15)
                if ok:
                    delivered += 1
                    latencies_us.append(lat)

            # Inject forged EpochRekeyNotice frames (untrusted signer + torsion key)
            for idx in range(forged_rekey_count):
                if idx % 2 == 0:
                    bad_rekey = EpochRekeyCodec.sign_rekey(
                        rogue_signer, new_epoch=99, ephemeral_x25519_pub=cluster.identities[1].x25519_public_bytes
                    )
                else:
                    # Valid header length with small-subgroup torsion key and invalid sig
                    bad_rekey = bytearray(
                        EpochRekeyCodec.sign_rekey(
                            cluster.identities[1],
                            new_epoch=50,
                            ephemeral_x25519_pub=cluster.identities[2].x25519_public_bytes,
                        )
                    )
                    bad_rekey[20:52] = b"\x00" * 32
                    bad_rekey = bytes(bad_rekey)
                cluster.daemons[8]._raw_sendto(2, bad_rekey)

            # Inject forged NodeRevocationNotice frames (untrusted signer)
            for idx in range(forged_revocation_count):
                bad_rev = NodeRevocationCodec.sign_revocation(
                    rogue_signer, revoked_node_id=2, effective_epoch=2, crl_seq=100 + idx
                )
                cluster.daemons[8]._raw_sendto(2, bad_rev)

            # Rotate to Epoch 2 via X25519 PCS group rekey
            e2, mat_e2 = cluster.rotate_epoch_pcs(1, 8, cipher_id=cipher_id)
            epochs_seen.append(e2)
            cluster.wait_control_sync(expected_epoch=e2, timeout_s=0.5)

            for _ in range(packets_per_epoch):
                seq_counter += 1
                ok, lat = cluster.send_e2e(mat_e2, seq_counter, payload, timeout_s=0.15)
                if ok:
                    delivered += 1
                    latencies_us.append(lat)

            # Revoke Relay 4 and rotate to Epoch 3 (excluding Relay 4 + rerouting around it)
            cluster.revoke_node(revoked_node_id=revoked_relay_id, effective_epoch=3, crl_seq=1)
            e3, mat_e3 = cluster.rotate_epoch_pcs(1, 8, cipher_id=cipher_id)
            epochs_seen.append(e3)
            cluster.wait_control_sync(
                expected_epoch=e3, expected_revoked_id=revoked_relay_id, timeout_s=0.5
            )

            # Stale Epoch 1 replay probes against Node 2 (after Epoch 3 purge)
            if sample_e1_frame is not None:
                for _ in range(stale_replay_count):
                    cluster.daemons[1]._raw_sendto(2, sample_e1_frame)

            # Post-revocation probes sent directly from revoked_relay_id -> Node 8
            rev_link_key = cluster.identities[revoked_relay_id].derive_pairwise_link_key(
                8, cluster.identities[8].x25519_public_bytes
            )
            for idx in range(revoked_node_probe_count):
                probe = DualLayerMeshCodec.seal_frame(
                    mat_e2,
                    seq_num=900_000 + idx,
                    prev_hop=revoked_relay_id,
                    next_hop=8,
                    hop_count=1,
                    ttl=8,
                    plaintext=b"revoked-probe",
                    link_key=rev_link_key,
                )
                cluster.daemons[revoked_relay_id]._raw_sendto(8, probe)

            # Epoch 3 traffic along self-healed backup path
            for _ in range(packets_per_epoch):
                seq_counter += 1
                ok, lat = cluster.send_e2e(mat_e3, seq_counter, payload, timeout_s=0.15)
                if ok:
                    delivered += 1
                    latencies_us.append(lat)

            time.sleep(0.01)
            t1_ns = time.monotonic_ns()
            counters = cluster.aggregate_counters()

        total_sent = packets_per_epoch * 3
        wall_ms = max(0.001, (t1_ns - t0_ns) / 1e6)
        lat_sorted = sorted(latencies_us)
        return EpochStressReport(
            transport_mode=transport_mode.value,
            total_sent=total_sent,
            delivered=delivered,
            pdr_pct=(100.0 * delivered / total_sent) if total_sent > 0 else 0.0,
            epochs_traversed=tuple(epochs_seen),
            revoked_node_id=revoked_relay_id,
            revoked_frames_blocked=counters["revoked_frames_blocked"],
            stale_epoch_frames_blocked=counters["stale_epoch_frames_blocked"],
            rekey_notices_verified=counters["rekey_notices_verified"],
            rekey_notices_forged_rejected=counters["rekey_notices_forged_rejected"],
            revocation_notices_verified=counters["revocation_notices_verified"],
            revocation_notices_forged_rejected=counters["revocation_notices_forged_rejected"],
            wall_ms=wall_ms,
            throughput_fps=delivered / (wall_ms / 1000.0),
            latency_p50_us=_percentile(lat_sorted, 50.0),
            latency_p99_us=_percentile(lat_sorted, 99.0),
        )
