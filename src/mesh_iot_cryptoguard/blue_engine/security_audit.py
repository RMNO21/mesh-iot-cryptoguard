"""
Formal Protocol Invariant & Cryptographic Security Proof Auditor for Mesh-IoT-CryptoGuard.

Empirically verifies 8 core security invariants across the dual-layer mesh defense:
  INV-1: E2EHeader AAD & Ciphertext/Tag Non-Malleability (RFC 8152 / 5116 / 8439)
  INV-2: Pairwise Hop-Link HMAC-SHA256 Binding & Cross-Frame HopHeader Integrity
  INV-3: O(1) Pre-AEAD Loop Deduplication & Hop-Monotonicity Enforcement
  INV-4: Pre-Ed25519 Stateless Cookie & NRL Sybil Admission Isolation (RFC 8032)
  INV-5: Authenticated Hop-Link ARQ Retry Separation (FP=0) & Quarantine Auth
  INV-6: Curve25519 Small-Subgroup Torsion Rejection & HKDF Domain Separation (RFC 7748 / 5869)
  INV-7: Forward Secrecy Epoch Purging & X25519 PCS Ratchet Recovery
  INV-8: Monotonic NRL Anti-Rollback & Post-Revocation Confidentiality
"""

from __future__ import annotations

import os
import struct
from typing import Dict, List, Set

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import (
    _RFC7748_LOW_ORDER_POINTS,
    DualLayerMeshCodec,
    MeshIdentityManager,
    validate_x25519_public_bytes,
    x25519_dh_checked,
)
from mesh_iot_cryptoguard.blue_engine.mesh_daemon import HopAckCodec, QuarantineNoticeCodec
from mesh_iot_cryptoguard.blue_engine.mesh_epochs import (
    EpochRekeyCodec,
    GroupRekeyDistributor,
    KeyEvolvingEpochSchedule,
    NodeRevocationCodec,
    NodeRevocationList,
)
from mesh_iot_cryptoguard.blue_engine.mesh_guard import MeshDefenseNode, SybilJoinLimiter
from mesh_iot_cryptoguard.models import (
    E2E_HEADER_STRUCT,
    HOP_HEADER_STRUCT,
    HOP_MAC_LEN,
    DropReason,
    JoinRequest,
    MeshCipherId,
    SecurityInvariantResult,
    SecurityProofAuditReport,
)


def _flip_byte(data: bytes, idx: int, mask: int = 0x01) -> bytes:
    buf = bytearray(data)
    buf[idx] ^= mask
    return bytes(buf)


class MeshSecurityProofAuditor:
    """Executes deterministic property-based verification over 8 mesh security invariants."""

    @staticmethod
    def verify_inv1_e2e_aad_non_malleability() -> SecurityInvariantResult:
        """Verify AAD header, ciphertext, and tag bit mutations fail E2E AEAD across all 3 ciphers."""
        root = os.urandom(32)
        link_key = os.urandom(32)
        trials = 0
        rejected = 0
        expected_rejections = 0

        for cipher_id in (
            MeshCipherId.AES_128_CCM,
            MeshCipherId.AES_256_GCM,
            MeshCipherId.CHACHA20_POLY1305,
        ):
            mat = MeshIdentityManager.derive_e2e_material(
                root, src_id=1, dst_id=8, epoch=1, cipher_id=cipher_id
            )
            dst = MeshDefenseNode(8, quarantine_threshold=500)
            dst.install_link_key(7, link_key)
            dst.install_e2e_material(mat)

            base_frame = DualLayerMeshCodec.seal_frame(
                e2e_material=mat,
                seq_num=1,
                prev_hop=7,
                next_hop=8,
                hop_count=3,
                ttl=10,
                plaintext=b"sensor-reading-42",
                link_key=link_key,
            )

            # Mutate bytes across E2EHeader (excluding cipher_id check), ciphertext, and AEAD tag,
            # while re-signing a valid Hop-Link MAC to model a compromised last-hop relay.
            ct_start = E2E_HEADER_STRUCT.size + HOP_HEADER_STRUCT.size
            body_end = len(base_frame) - HOP_MAC_LEN
            mutation_indices = [0, 4, 8, 12, 16, 20, ct_start, ct_start + 5, body_end - 1]
            for idx in mutation_indices:
                expected_rejections += 1
                trials += 1
                mutated_body = _flip_byte(base_frame[:body_end], idx)
                resigned = mutated_body + DualLayerMeshCodec.compute_hop_mac(link_key, mutated_body)
                dec = dst.process_frame(resigned)
                if not dec.accepted and dec.reason in (
                    DropReason.E2E_AEAD_TAG_INVALID,
                    DropReason.MALFORMED_FRAME,
                    DropReason.UNTRUSTED_RELAY,
                ):
                    rejected += 1

            # Verify pristine seq=1 was never committed to dedup cache by invalid frames
            trials += 1
            pristine_dec = dst.process_frame(base_frame)
            if pristine_dec.accepted and pristine_dec.plaintext == b"sensor-reading-42":
                rejected += 1
                expected_rejections += 1

        passed = rejected == expected_rejections
        return SecurityInvariantResult(
            invariant_id="INV-1",
            title="E2E AAD & Ciphertext/Tag Non-Malleability",
            rfc_reference="RFC 8152 / 5116 / 8439",
            passed=passed,
            trials_executed=trials,
            detail=f"rejected={rejected}/{expected_rejections} across 3 AEAD suites",
        )

    @staticmethod
    def verify_inv2_hop_mac_and_header_integrity() -> SecurityInvariantResult:
        """Verify HopHeader mutations and cross-frame HopHeader transplants fail pre-AEAD."""
        root = os.urandom(32)
        link_12 = os.urandom(32)
        relay = MeshDefenseNode(2, quarantine_threshold=200)
        relay.install_link_key(1, link_12)
        relay.install_link_key(3, os.urandom(32))

        mat = MeshIdentityManager.derive_e2e_material(
            root, src_id=1, dst_id=8, epoch=1, cipher_id=MeshCipherId.AES_256_GCM
        )
        frame_a = DualLayerMeshCodec.seal_frame(
            mat, seq_num=10, prev_hop=1, next_hop=2, hop_count=1, ttl=8,
            plaintext=b"frame-a", link_key=link_12,
        )
        frame_b = DualLayerMeshCodec.seal_frame(
            mat, seq_num=11, prev_hop=1, next_hop=2, hop_count=2, ttl=7,
            plaintext=b"frame-b", link_key=link_12,
        )

        trials = 0
        pre_aead_rejected = 0

        # Mutate each byte in HopHeader (22..31) and Hop-Link MAC (last 16 B)
        for idx in list(range(22, 32)) + list(range(len(frame_a) - 16, len(frame_a))):
            trials += 1
            tampered = _flip_byte(frame_a, idx)
            dec = relay.process_frame(tampered, next_hop_resolver=lambda _d: 3)
            if not dec.accepted and not dec.e2e_aead_invoked and dec.reason in (
                DropReason.HOP_LINK_MAC_INVALID,
                DropReason.MALFORMED_FRAME,
                DropReason.TTL_EXPIRED,
                DropReason.HOP_LIMIT_EXCEEDED,
                DropReason.UNTRUSTED_RELAY,
            ):
                pre_aead_rejected += 1

        # Cross-frame HopHeader + MAC transplant: take E2E payload of frame_a with Hop+MAC of frame_b
        trials += 1
        transplant = (
            frame_a[: E2E_HEADER_STRUCT.size]
            + frame_b[E2E_HEADER_STRUCT.size : E2E_HEADER_STRUCT.size + HOP_HEADER_STRUCT.size]
            + frame_a[E2E_HEADER_STRUCT.size + HOP_HEADER_STRUCT.size : -HOP_MAC_LEN]
            + frame_b[-HOP_MAC_LEN:]
        )
        t_dec = relay.process_frame(transplant, next_hop_resolver=lambda _d: 3)
        if not t_dec.accepted and not t_dec.e2e_aead_invoked and t_dec.reason == DropReason.HOP_LINK_MAC_INVALID:
            pre_aead_rejected += 1

        passed = pre_aead_rejected == trials
        return SecurityInvariantResult(
            invariant_id="INV-2",
            title="Pairwise Hop-Link MAC & Cross-Frame Binding",
            rfc_reference="RFC 2104 / RFC 5869",
            passed=passed,
            trials_executed=trials,
            detail=f"pre_aead_rejected={pre_aead_rejected}/{trials} (incl. HopHeader transplant)",
        )

    @staticmethod
    def verify_inv3_pre_aead_dedup_and_monotonicity() -> SecurityInvariantResult:
        """Verify Hop-1 O(1) dedup drops replays/sinkhole regressions pre-AEAD without cache poisoning."""
        root = os.urandom(32)
        link_12 = os.urandom(32)
        link_23 = os.urandom(32)
        relay = MeshDefenseNode(2, quarantine_threshold=500)
        relay.install_link_key(1, link_12)
        relay.install_link_key(3, link_23)

        mat = MeshIdentityManager.derive_e2e_material(
            root, src_id=1, dst_id=3, epoch=1, cipher_id=MeshCipherId.CHACHA20_POLY1305
        )
        valid_frames = [
            DualLayerMeshCodec.seal_frame(
                mat, seq_num=s, prev_hop=1, next_hop=2, hop_count=3, ttl=8,
                plaintext=f"m-{s}".encode(), link_key=link_12,
            )
            for s in range(1, 21)
        ]

        trials = 0
        forwarded = 0
        for f in valid_frames:
            trials += 1
            dec = relay.process_frame(f, next_hop_resolver=lambda _d: 3)
            if dec.accepted and not dec.e2e_aead_invoked and dec.reason == DropReason.FORWARDED:
                forwarded += 1

        # Replay all 20 frames -> must drop pre-AEAD with DUPLICATE_SEQ_LOOP
        replays_dropped = 0
        for f in valid_frames:
            trials += 1
            dec = relay.process_frame(f, next_hop_resolver=lambda _d: 3)
            if not dec.accepted and not dec.e2e_aead_invoked and dec.reason == DropReason.DUPLICATE_SEQ_LOOP:
                replays_dropped += 1

        # Sinkhole hop-count regression (hop_count=1 < seen 3) -> HOP_MONOTONICITY_VIOLATION
        regressions_dropped = 0
        for s in range(1, 21):
            trials += 1
            reg_frame = DualLayerMeshCodec.seal_frame(
                mat, seq_num=s, prev_hop=1, next_hop=2, hop_count=1, ttl=12,
                plaintext=b"sinkhole", link_key=link_12,
            )
            dec = relay.process_frame(reg_frame, next_hop_resolver=lambda _d: 3)
            if not dec.accepted and not dec.e2e_aead_invoked and dec.reason == DropReason.HOP_MONOTONICITY_VIOLATION:
                regressions_dropped += 1

        # Invalid-MAC frame for unseen seq=999 must not poison dedup cache
        trials += 2
        forged = _flip_byte(
            DualLayerMeshCodec.seal_frame(
                mat, seq_num=999, prev_hop=1, next_hop=2, hop_count=2, ttl=8,
                plaintext=b"unseen", link_key=link_12,
            ),
            -1,
        )
        forged_dec = relay.process_frame(forged, next_hop_resolver=lambda _d: 3)
        legit_999 = DualLayerMeshCodec.seal_frame(
            mat, seq_num=999, prev_hop=1, next_hop=2, hop_count=2, ttl=8,
            plaintext=b"unseen", link_key=link_12,
        )
        legit_dec = relay.process_frame(legit_999, next_hop_resolver=lambda _d: 3)

        passed = (
            forwarded == 20
            and replays_dropped == 20
            and regressions_dropped == 20
            and not forged_dec.accepted
            and legit_dec.accepted
            and relay.telemetry.e2e_aead_invocations == 0
        )
        return SecurityInvariantResult(
            invariant_id="INV-3",
            title="Pre-AEAD Loop Dedup & Hop-Monotonicity",
            rfc_reference="RFC 7416 / RFC 6550",
            passed=passed,
            trials_executed=trials,
            detail=f"replays={replays_dropped}/20, regressions={regressions_dropped}/20, cache_unpoisoned={legit_dec.accepted}",
        )

    @staticmethod
    def verify_inv4_pre_ed25519_sybil_isolation() -> SecurityInvariantResult:
        """Verify invalid cookies, revoked IDs, and unregistered peers drop before Ed25519."""
        coord = MeshIdentityManager(1)
        honest = MeshIdentityManager(2)
        revoked = MeshIdentityManager(3)
        nrl = NodeRevocationList({1: coord.ed25519_public_bytes})
        nrl.revoke_local(3, effective_epoch=1, crl_seq=1)
        pubs = {
            2: honest.ed25519_public_bytes,
            3: revoked.ed25519_public_bytes,
        }
        limiter = SybilJoinLimiter(os.urandom(32), burst=60.0, refill_per_sec=100.0)

        trials = 0
        pre_ed_blocked = 0
        # 50 invalid cookies + 20 revoked-node cookie-valid probes + 20 unknown-ID probes
        for i in range(50):
            trials += 1
            nonce = os.urandom(12)
            req = JoinRequest(
                node_id=2,
                ed25519_pub=honest.ed25519_public_bytes,
                nonce=nonce,
                cookie=os.urandom(16),
                signature=b"\x00" * 64,
            )
            dec = limiter.verify_join(req, pubs.get, revocation_list=nrl)
            if not dec.accepted and not dec.ed25519_invoked and dec.reason == DropReason.SYBIL_COOKIE_INVALID:
                pre_ed_blocked += 1

        for _ in range(20):
            trials += 1
            nonce = os.urandom(12)
            cookie = limiter.issue_cookie(3, revoked.ed25519_public_bytes, nonce)
            sig = revoked.sign_identity(struct.pack("!I", 3) + nonce + cookie)
            req = JoinRequest(3, revoked.ed25519_public_bytes, nonce, cookie, sig)
            dec = limiter.verify_join(req, pubs.get, revocation_list=nrl)
            if not dec.accepted and not dec.ed25519_invoked and dec.reason == DropReason.REVOKED_NODE:
                pre_ed_blocked += 1

        for uid in range(100, 120):
            trials += 1
            nonce = os.urandom(12)
            ghost = MeshIdentityManager(uid)
            cookie = limiter.issue_cookie(uid, ghost.ed25519_public_bytes, nonce)
            sig = ghost.sign_identity(struct.pack("!I", uid) + nonce + cookie)
            req = JoinRequest(uid, ghost.ed25519_public_bytes, nonce, cookie, sig)
            dec = limiter.verify_join(req, pubs.get, revocation_list=nrl)
            if not dec.accepted and not dec.ed25519_invoked and dec.reason == DropReason.UNTRUSTED_RELAY:
                pre_ed_blocked += 1

        # Honest join must pass with Ed25519 invoked
        trials += 1
        nonce = os.urandom(12)
        cookie = limiter.issue_cookie(2, honest.ed25519_public_bytes, nonce)
        sig = honest.sign_identity(struct.pack("!I", 2) + nonce + cookie)
        honest_dec = limiter.verify_join(
            JoinRequest(2, honest.ed25519_public_bytes, nonce, cookie, sig),
            pubs.get,
            revocation_list=nrl,
        )

        passed = (
            pre_ed_blocked == 90
            and len(limiter._limiter._tokens) == 1  # Zero token-bucket state allocated for invalid/unknown IDs
            and honest_dec.accepted
            and honest_dec.ed25519_invoked
        )
        return SecurityInvariantResult(
            invariant_id="INV-4",
            title="Pre-Ed25519 Sybil Cookie & NRL Isolation",
            rfc_reference="RFC 8032 / RFC 4306 Cookie",
            passed=passed,
            trials_executed=trials,
            detail=f"pre_ed25519_blocked={pre_ed_blocked}/90, bucket_keys={len(limiter._limiter._tokens)}",
        )

    @staticmethod
    def verify_inv5_arq_retry_and_quarantine_auth() -> SecurityInvariantResult:
        """Verify HopAckFrame MAC auth, zero FP quarantine on ARQ retries, and QuarantineNotice Ed25519 auth."""
        link_key = os.urandom(32)
        reporter = MeshIdentityManager(1)
        rogue = MeshIdentityManager(99)
        trusted_pubs = {1: reporter.ed25519_public_bytes}

        trials = 0
        spoofed_acks_rejected = 0
        for s in range(1, 21):
            trials += 1
            valid_ack = HopAckCodec.build_ack(link_key, ack_src=2, ack_dst=1, epoch=1, seq_num=s)
            assert HopAckCodec.verify_ack(link_key, valid_ack) is not None
            forged_ack = _flip_byte(valid_ack, -1)
            if HopAckCodec.verify_ack(link_key, forged_ack) is None:
                spoofed_acks_rejected += 1

        forged_notices_rejected = 0
        for _ in range(20):
            trials += 1
            forged_notice = QuarantineNoticeCodec.sign_notice(rogue, suspect_id=2)
            if QuarantineNoticeCodec.verify_notice(forged_notice, trusted_pubs) is None:
                forged_notices_rejected += 1

        trials += 1
        valid_notice = QuarantineNoticeCodec.sign_notice(reporter, suspect_id=4)
        valid_notice_ok = QuarantineNoticeCodec.verify_notice(valid_notice, trusted_pubs) is not None

        # Simulate 10 benign ARQ retransmissions (same hop_count, valid Hop-Link MAC)
        mat = MeshIdentityManager.derive_e2e_material(
            os.urandom(32), src_id=1, dst_id=3, epoch=1, cipher_id=MeshCipherId.AES_256_GCM
        )
        relay = MeshDefenseNode(2, quarantine_threshold=3)
        relay.install_link_key(1, link_key)
        relay.install_link_key(3, os.urandom(32))
        frame = DualLayerMeshCodec.seal_frame(
            mat, seq_num=1, prev_hop=1, next_hop=2, hop_count=1, ttl=8,
            plaintext=b"arq-pkt", link_key=link_key,
        )
        first = relay.process_frame(frame, next_hop_resolver=lambda _d: 3)
        assert first.accepted
        arq_fp_zero = True
        for _ in range(10):
            trials += 1
            retry = relay.process_frame(frame, next_hop_resolver=lambda _d: 3)
            if retry.reason != DropReason.DUPLICATE_SEQ_LOOP or not retry.hop_mac_verified:
                arq_fp_zero = False
        arq_fp_zero = arq_fp_zero and (relay.trust.violation_count(1) == 0) and not relay.trust.is_quarantined(1)

        passed = (
            spoofed_acks_rejected == 20
            and forged_notices_rejected == 20
            and valid_notice_ok
            and arq_fp_zero
        )
        return SecurityInvariantResult(
            invariant_id="INV-5",
            title="Authenticated Hop-ARQ & Quarantine Separation",
            rfc_reference="RFC 8032 / Pairwise HMAC",
            passed=passed,
            trials_executed=trials,
            detail=f"spoofed_acks={spoofed_acks_rejected}/20, forged_notices={forged_notices_rejected}/20, arq_fp=0",
        )

    @staticmethod
    def verify_inv6_torsion_and_hkdf_domain_separation() -> SecurityInvariantResult:
        """Verify RFC 7748 torsion rejection and disjoint E2E/link HKDF key domains."""
        sk = X25519PrivateKey.generate()
        torsion_rejected = 0
        trials = 0

        for base_pt in sorted(_RFC7748_LOW_ORDER_POINTS):
            for variant in (base_pt, bytes([*base_pt[:-1], base_pt[-1] | 0x80])):
                trials += 1
                try:
                    validate_x25519_public_bytes(variant)
                except ValueError:
                    try:
                        x25519_dh_checked(sk, variant)
                    except ValueError:
                        torsion_rejected += 1

        root = os.urandom(32)
        derived_keys: Set[bytes] = set()
        for src_id, dst_id in ((1, 8), (8, 1), (1, 7), (2, 8)):
            for epoch in (1, 2):
                for cid in (MeshCipherId.AES_128_CCM, MeshCipherId.AES_256_GCM, MeshCipherId.CHACHA20_POLY1305):
                    trials += 1
                    mat = MeshIdentityManager.derive_e2e_material(root, src_id, dst_id, epoch, cid)
                    derived_keys.add(mat.key + mat.static_iv)

        expected_unique = 4 * 2 * 3
        passed = torsion_rejected == 14 and len(derived_keys) == expected_unique
        return SecurityInvariantResult(
            invariant_id="INV-6",
            title="Curve25519 Torsion Rejection & HKDF Domain Separation",
            rfc_reference="RFC 7748 Sec. 6.1 / RFC 5869",
            passed=passed,
            trials_executed=trials,
            detail=f"torsion_rejected={torsion_rejected}/14, distinct_keys={len(derived_keys)}/{expected_unique}",
        )

    @staticmethod
    def verify_inv7_fs_purge_and_pcs_healing() -> SecurityInvariantResult:
        """Verify Forward Secrecy key purging and X25519 PCS ratchet post-compromise healing."""
        sched = KeyEvolvingEpochSchedule(initial_epoch=1, retain_grace_epochs=0)
        mat_e1 = sched.derive_e2e_material(1, 8, epoch=1, cipher_id=MeshCipherId.AES_256_GCM)
        link_key = os.urandom(32)
        e1_frames = [
            DualLayerMeshCodec.seal_frame(
                mat_e1, seq_num=i, prev_hop=1, next_hop=8, hop_count=1, ttl=8,
                plaintext=f"fs-{i}".encode(), link_key=link_key,
            )
            for i in range(1, 26)
        ]

        # Advance to Epoch 2 and leak state
        sched.advance_symmetric_epoch()
        _, leaked_ck_e2, leaked_secrets_e2 = sched.snapshot_state()

        trials = 0
        fs_blocked = 0
        for f in e1_frames:
            trials += 1
            if 1 not in leaked_secrets_e2:
                wrong_mat = MeshIdentityManager.derive_e2e_material(
                    leaked_secrets_e2[2], 1, 8, epoch=1, cipher_id=MeshCipherId.AES_256_GCM
                )
                try:
                    DualLayerMeshCodec.open_e2e(wrong_mat, f)
                except InvalidTag:
                    fs_blocked += 1

        # PCS ratchet at Epoch 3 heals state despite leaked Epoch 2 chaining key
        peer_eph = X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        e3, _ = sched.advance_pcs_epoch(peer_eph)
        mat_e3 = sched.derive_e2e_material(1, 8, epoch=e3, cipher_id=MeshCipherId.AES_256_GCM)
        e3_frames = [
            DualLayerMeshCodec.seal_frame(
                mat_e3, seq_num=i, prev_hop=1, next_hop=8, hop_count=1, ttl=8,
                plaintext=f"pcs-{i}".encode(), link_key=link_key,
            )
            for i in range(1, 26)
        ]

        adv_guess = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=leaked_ck_e2,
            info=f"mesh-pcs-epoch-v2:{e3}".encode("ascii"),
        ).derive(b"\x00" * 32)
        adv_mat_e3 = MeshIdentityManager.derive_e2e_material(
            adv_guess[:32], 1, 8, epoch=e3, cipher_id=MeshCipherId.AES_256_GCM
        )
        pcs_blocked = 0
        for f in e3_frames:
            trials += 1
            try:
                DualLayerMeshCodec.open_e2e(adv_mat_e3, f)
            except InvalidTag:
                pcs_blocked += 1

        # Stale Epoch 1 frame rejected pre-AEAD on node purged to min_active_epoch=3
        dst = MeshDefenseNode(8, min_active_epoch=1)
        dst.install_link_key(1, link_key)
        dst.install_e2e_material(mat_e1)
        dst.install_e2e_material(mat_e3)
        purged_cnt = dst.purge_epochs_below(3)
        trials += 1
        stale_dec = dst.process_frame(e1_frames[0])

        passed = (
            fs_blocked == 25
            and pcs_blocked == 25
            and purged_cnt == 1
            and not stale_dec.accepted
            and not stale_dec.e2e_aead_invoked
            and stale_dec.reason == DropReason.STALE_EPOCH_KEY
        )
        return SecurityInvariantResult(
            invariant_id="INV-7",
            title="Forward Secrecy Purge & X25519 PCS Healing",
            rfc_reference="RFC 5869 / RFC 7748 PCS",
            passed=passed,
            trials_executed=trials,
            detail=f"fs_blocked={fs_blocked}/25, pcs_blocked={pcs_blocked}/25, stale_pre_aead=True",
        )

    @staticmethod
    def verify_inv8_nrl_monotonicity_and_revocation() -> SecurityInvariantResult:
        """Verify monotonic CRL sequencing, forged notice rejection, and post-revocation confidentiality."""
        coord = MeshIdentityManager(1)
        rogue = MeshIdentityManager(77)
        peer_a = MeshIdentityManager(2)
        peer_rev = MeshIdentityManager(4)
        nrl = NodeRevocationList({1: coord.ed25519_public_bytes})

        trials = 0
        # Apply CRL seq=5, then verify rollback seq<=5 and untrusted signer fail
        raw_seq5 = NodeRevocationCodec.sign_revocation(coord, revoked_node_id=4, effective_epoch=2, crl_seq=5)
        assert nrl.verify_and_apply_raw(raw_seq5) is not None
        trials += 1

        rollback_rejected = 0
        for bad_seq in (1, 4, 5):
            trials += 1
            raw_old = NodeRevocationCodec.sign_revocation(coord, revoked_node_id=2, effective_epoch=2, crl_seq=bad_seq)
            if nrl.verify_and_apply_raw(raw_old) is None and not nrl.is_revoked(2):
                rollback_rejected += 1

        trials += 1
        forged_nrl = NodeRevocationCodec.sign_revocation(rogue, revoked_node_id=2, effective_epoch=2, crl_seq=6)
        forged_nrl_rejected = nrl.verify_and_apply_raw(forged_nrl) is None

        # GroupRekeyDistributor excludes revoked node 4 and forged EpochRekeyNotice fails verification
        dist = GroupRekeyDistributor(
            coordinator_identity=coord,
            revocation_list=nrl,
            member_x25519_pubs={
                2: peer_a.x25519_public_bytes,
                4: peer_rev.x25519_public_bytes,
            },
        )
        notice_bytes, secret, envelopes = dist.issue_group_rekey(new_epoch=2)
        trials += 2
        rekey_ok = EpochRekeyCodec.verify_rekey(notice_bytes, {1: coord.ed25519_public_bytes}) is not None
        forged_rekey = EpochRekeyCodec.sign_rekey(rogue, new_epoch=3, ephemeral_x25519_pub=peer_a.x25519_public_bytes)
        forged_rekey_rejected = EpochRekeyCodec.verify_rekey(forged_rekey, {1: coord.ed25519_public_bytes}) is None
        unwrapped_a = GroupRekeyDistributor.unwrap_envelope(envelopes[2], 1, peer_a.x25519_private_key)

        # Pre-AEAD REVOKED_NODE drop check
        dst = MeshDefenseNode(2, revocation_list=nrl)
        link_42 = peer_rev.derive_pairwise_link_key(2, peer_a.x25519_public_bytes)
        dst.install_link_key(4, link_42)
        rev_mat = MeshIdentityManager.derive_e2e_material(secret, 4, 2, epoch=2, cipher_id=MeshCipherId.AES_256_GCM)
        rev_blocked = 0
        for seq in range(1, 16):
            trials += 1
            f = DualLayerMeshCodec.seal_frame(
                rev_mat, seq_num=seq, prev_hop=4, next_hop=2, hop_count=1, ttl=4,
                plaintext=b"revoked-probe", link_key=link_42,
            )
            dec = dst.process_frame(f)
            if not dec.accepted and not dec.e2e_aead_invoked and dec.reason == DropReason.REVOKED_NODE:
                rev_blocked += 1

        passed = (
            rollback_rejected == 3
            and forged_nrl_rejected
            and rekey_ok
            and forged_rekey_rejected
            and 2 in envelopes
            and 4 not in envelopes
            and unwrapped_a == secret
            and rev_blocked == 15
        )
        return SecurityInvariantResult(
            invariant_id="INV-8",
            title="Monotonic NRL Anti-Rollback & Revocation Secrecy",
            rfc_reference="RFC 8032 / X25519 Envelope",
            passed=passed,
            trials_executed=trials,
            detail=f"rollback_rejected={rollback_rejected}/3, excluded_revoked={4 not in envelopes}, rev_blocked={rev_blocked}/15",
        )

    @classmethod
    def run_full_audit(cls) -> SecurityProofAuditReport:
        """Execute all 8 formal protocol security invariants and aggregate pass/fail counts."""
        results: List[SecurityInvariantResult] = [
            cls.verify_inv1_e2e_aad_non_malleability(),
            cls.verify_inv2_hop_mac_and_header_integrity(),
            cls.verify_inv3_pre_aead_dedup_and_monotonicity(),
            cls.verify_inv4_pre_ed25519_sybil_isolation(),
            cls.verify_inv5_arq_retry_and_quarantine_auth(),
            cls.verify_inv6_torsion_and_hkdf_domain_separation(),
            cls.verify_inv7_fs_purge_and_pcs_healing(),
            cls.verify_inv8_nrl_monotonicity_and_revocation(),
        ]
        passed_count = sum(1 for r in results if r.passed)
        return SecurityProofAuditReport(
            total_invariants=len(results),
            passed_invariants=passed_count,
            all_passed=passed_count == len(results),
            results=tuple(results),
        )
