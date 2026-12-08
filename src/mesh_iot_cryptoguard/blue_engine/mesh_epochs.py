"""
Key-Evolving Mesh Epochs, Forward Secrecy, Post-Compromise Security & Node Revocation Lists:
- RFC 7748 Section 6.1 X25519 small-subgroup / torsion-point rejection
- KeyEvolvingEpochSchedule: HKDF-SHA256 chaining + X25519 ephemeral PCS ratcheting + FS key purge
- GroupRekeyDistributor: revocation-aware X25519+ChaCha20-Poly1305 per-member epoch wrapping
- NodeRevocationList (NRL): monotonic CRL-sequenced, Ed25519-signed node revocation control
- EpochRekeyCodec & NodeRevocationCodec: 116 B and 92 B signed control-plane wire codecs
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
import threading
import time
from typing import Dict, Iterable, Optional, Set, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import (
    E2ESessionMaterial,
    MeshIdentityManager,
    validate_x25519_public_bytes,
    x25519_dh_checked,
)
from mesh_iot_cryptoguard.models import (
    EPOCH_REKEY_MAGIC,
    NODE_REVOCATION_MAGIC,
    EpochKeyEnvelope,
    EpochRekeyNotice,
    MeshCipherId,
    NodeRevocationNotice,
    RevocationEntry,
)


class EpochRekeyCodec:
    """Signs and verifies 116-byte Ed25519-authenticated epoch evolution notices."""

    @staticmethod
    def sign_rekey(
        issuer_identity: MeshIdentityManager,
        new_epoch: int,
        ephemeral_x25519_pub: bytes,
        flags: int = 0,
        timestamp_ns: Optional[int] = None,
    ) -> bytes:
        validate_x25519_public_bytes(ephemeral_x25519_pub)
        ts_ns = time.monotonic_ns() if timestamp_ns is None else timestamp_ns
        body = struct.pack(
            "!4sIHHQ32s",
            EPOCH_REKEY_MAGIC,
            issuer_identity.node_id,
            new_epoch,
            flags,
            ts_ns,
            ephemeral_x25519_pub,
        )
        sig = issuer_identity.sign_identity(body)
        return EpochRekeyNotice(
            issuer_id=issuer_identity.node_id,
            new_epoch=new_epoch,
            flags=flags,
            timestamp_ns=ts_ns,
            ephemeral_x25519_pub=ephemeral_x25519_pub,
            signature=sig,
        ).pack()

    @staticmethod
    def verify_rekey(raw: bytes, authority_pubs: Dict[int, bytes]) -> Optional[EpochRekeyNotice]:
        try:
            notice = EpochRekeyNotice.unpack(raw)
        except ValueError:
            return None
        pub = authority_pubs.get(notice.issuer_id)
        if pub is None:
            return None
        if not MeshIdentityManager.verify_identity(pub, notice.signed_body(), notice.signature):
            return None
        try:
            validate_x25519_public_bytes(notice.ephemeral_x25519_pub)
        except ValueError:
            return None
        return notice


class NodeRevocationCodec:
    """Signs and verifies 92-byte Ed25519-authenticated Node Revocation List updates."""

    @staticmethod
    def sign_revocation(
        issuer_identity: MeshIdentityManager,
        revoked_node_id: int,
        effective_epoch: int,
        crl_seq: int,
        reason_code: int = 1,
        timestamp_ns: Optional[int] = None,
    ) -> bytes:
        ts_ns = time.monotonic_ns() if timestamp_ns is None else timestamp_ns
        body = struct.pack(
            "!4sIIHIHQ",
            NODE_REVOCATION_MAGIC,
            issuer_identity.node_id,
            revoked_node_id,
            effective_epoch,
            crl_seq,
            reason_code,
            ts_ns,
        )
        sig = issuer_identity.sign_identity(body)
        return NodeRevocationNotice(
            issuer_id=issuer_identity.node_id,
            revoked_node_id=revoked_node_id,
            effective_epoch=effective_epoch,
            crl_seq=crl_seq,
            reason_code=reason_code,
            timestamp_ns=ts_ns,
            signature=sig,
        ).pack()

    @staticmethod
    def verify_revocation(
        raw: bytes, authority_pubs: Dict[int, bytes]
    ) -> Optional[NodeRevocationNotice]:
        try:
            notice = NodeRevocationNotice.unpack(raw)
        except ValueError:
            return None
        pub = authority_pubs.get(notice.issuer_id)
        if pub is None:
            return None
        if not MeshIdentityManager.verify_identity(pub, notice.signed_body(), notice.signature):
            return None
        return notice


class NodeRevocationList:
    """
    Monotonic-CRL-sequenced, Ed25519-authenticated Node Revocation List (NRL).
    Rejects stale/replayed CRL sequences and tracks effective revocation epochs.
    """

    def __init__(self, authority_pubs: Optional[Dict[int, bytes]] = None) -> None:
        self._lock = threading.RLock()
        self.authority_pubs: Dict[int, bytes] = dict(authority_pubs or {})
        self.entries: Dict[int, RevocationEntry] = {}
        self.highest_crl_seq: int = 0

    def register_authority(self, issuer_id: int, ed25519_pub: bytes) -> None:
        with self._lock:
            self.authority_pubs[issuer_id] = ed25519_pub

    def apply_notice(self, notice: NodeRevocationNotice) -> bool:
        """Verify authority and monotonic CRL sequence, then record node revocation."""
        with self._lock:
            pub = self.authority_pubs.get(notice.issuer_id)
            if pub is None:
                return False
            if not MeshIdentityManager.verify_identity(pub, notice.signed_body(), notice.signature):
                return False
            if notice.crl_seq <= self.highest_crl_seq:
                return False
            self.highest_crl_seq = notice.crl_seq
            self.entries[notice.revoked_node_id] = RevocationEntry(
                node_id=notice.revoked_node_id,
                effective_epoch=notice.effective_epoch,
                crl_seq=notice.crl_seq,
                reason_code=notice.reason_code,
                timestamp_ns=notice.timestamp_ns,
            )
            return True

    def verify_and_apply_raw(self, raw: bytes) -> Optional[NodeRevocationNotice]:
        with self._lock:
            notice = NodeRevocationCodec.verify_revocation(raw, self.authority_pubs)
            if notice is None:
                return None
            if not self.apply_notice(notice):
                return None
            return notice

    def revoke_local(
        self,
        node_id: int,
        effective_epoch: int,
        crl_seq: Optional[int] = None,
        reason_code: int = 1,
    ) -> RevocationEntry:
        with self._lock:
            seq = self.highest_crl_seq + 1 if crl_seq is None else crl_seq
            if seq <= self.highest_crl_seq:
                raise ValueError("crl_seq must strictly advance highest_crl_seq")
            self.highest_crl_seq = seq
            entry = RevocationEntry(
                node_id=node_id,
                effective_epoch=effective_epoch,
                crl_seq=seq,
                reason_code=reason_code,
                timestamp_ns=time.monotonic_ns(),
            )
            self.entries[node_id] = entry
            return entry

    def is_revoked(self, node_id: int, epoch: Optional[int] = None) -> bool:
        with self._lock:
            entry = self.entries.get(node_id)
            if entry is None:
                return False
            if epoch is None:
                return True
            return epoch >= entry.effective_epoch

    @property
    def revoked_ids(self) -> Set[int]:
        with self._lock:
            return set(self.entries.keys())


class KeyEvolvingEpochSchedule:
    """
    Forward-Secret (FS) and Post-Compromise-Secure (PCS) Mesh Epoch Key Schedule.

    Maintains a one-way HKDF-SHA256 chaining key mixed with ephemeral X25519 ECDH
    entropy during PCS rekey steps, and purges retired epoch secrets beyond
    `retain_grace_epochs` to guarantee Forward Secrecy upon state compromise.
    """

    def __init__(
        self,
        initial_root_secret: Optional[bytes] = None,
        initial_epoch: int = 1,
        retain_grace_epochs: int = 0,
    ) -> None:
        if initial_epoch < 1:
            raise ValueError("initial_epoch must be >= 1")
        if retain_grace_epochs < 0:
            raise ValueError("retain_grace_epochs must be >= 0")
        seed = initial_root_secret if initial_root_secret is not None else os.urandom(32)
        if len(seed) < 32:
            raise ValueError("initial_root_secret must be at least 32 bytes")
        self.current_epoch: int = initial_epoch
        self.retain_grace_epochs: int = retain_grace_epochs
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=b"mesh-epoch-init-v2",
            info=f"init:{initial_epoch}".encode("ascii"),
        ).derive(seed)
        self._epoch_secrets: Dict[int, bytes] = {initial_epoch: okm[:32]}
        self._chaining_key: bytes = okm[32:]

    @property
    def min_active_epoch(self) -> int:
        return max(1, self.current_epoch - self.retain_grace_epochs)

    def _purge_retired_epochs(self) -> Tuple[int, ...]:
        cutoff = self.min_active_epoch
        purged = [ep for ep in list(self._epoch_secrets.keys()) if ep < cutoff]
        for ep in purged:
            self._epoch_secrets.pop(ep, None)
        return tuple(sorted(purged))

    def advance_symmetric_epoch(self) -> int:
        """Advance epoch via one-way HKDF-SHA256 chaining (FS, non-PCS)."""
        next_epoch = self.current_epoch + 1
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=self._chaining_key,
            info=f"mesh-sym-epoch-v2:{next_epoch}".encode("ascii"),
        ).derive(self._chaining_key)
        self._epoch_secrets[next_epoch] = okm[:32]
        self._chaining_key = okm[32:]
        self.current_epoch = next_epoch
        self._purge_retired_epochs()
        return next_epoch

    def advance_pcs_epoch(
        self,
        peer_ephemeral_x25519_pub: bytes,
        local_ephemeral_sk: Optional[X25519PrivateKey] = None,
    ) -> Tuple[int, bytes]:
        """
        Advance epoch via X25519 ephemeral ECDH + HKDF-Extract/Expand ratcheting,
        restoring Post-Compromise Security after prior chaining-key exposure.
        """
        sk = local_ephemeral_sk if local_ephemeral_sk is not None else X25519PrivateKey.generate()
        ecdh_ss = x25519_dh_checked(sk, peer_ephemeral_x25519_pub)
        next_epoch = self.current_epoch + 1
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=self._chaining_key,
            info=f"mesh-pcs-epoch-v2:{next_epoch}".encode("ascii"),
        ).derive(ecdh_ss)
        self._epoch_secrets[next_epoch] = okm[:32]
        self._chaining_key = okm[32:]
        self.current_epoch = next_epoch
        self._purge_retired_epochs()
        local_pub_bytes = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return next_epoch, local_pub_bytes

    def install_external_epoch_secret(self, epoch: int, epoch_secret: bytes) -> None:
        """Install a group-distributed epoch secret and advance/purge retired keys."""
        if len(epoch_secret) != 32:
            raise ValueError("epoch_secret must be 32 bytes")
        if epoch < self.min_active_epoch:
            raise ValueError(f"Epoch {epoch} below min_active_epoch {self.min_active_epoch}")
        self._epoch_secrets[epoch] = epoch_secret
        if epoch > self.current_epoch:
            # Mix installed secret into chaining key so past chaining state cannot recover future steps
            self._chaining_key = hmac.new(
                self._chaining_key, epoch_secret + struct.pack("!H", epoch), hashlib.sha256
            ).digest()
            self.current_epoch = epoch
            self._purge_retired_epochs()

    def derive_e2e_material(
        self,
        src_id: int,
        dst_id: int,
        epoch: int,
        cipher_id: MeshCipherId,
    ) -> E2ESessionMaterial:
        epoch_secret = self._epoch_secrets.get(epoch)
        if epoch_secret is None:
            raise KeyError(f"Epoch {epoch} secret is unavailable or purged for Forward Secrecy")
        return MeshIdentityManager.derive_e2e_material(
            epoch_secret, src_id=src_id, dst_id=dst_id, epoch=epoch, cipher_id=cipher_id
        )

    @staticmethod
    def derive_pairwise_epoch_link_key(
        local_id: int,
        peer_id: int,
        local_ephemeral_sk: X25519PrivateKey,
        peer_ephemeral_pub: bytes,
        epoch: int,
    ) -> bytes:
        """Derive a fresh epoch-scoped 256-bit pairwise Hop-Link MAC key via X25519."""
        ecdh_ss = x25519_dh_checked(local_ephemeral_sk, peer_ephemeral_pub)
        lo_id, hi_id = sorted((local_id, peer_id))
        info = f"mesh-link-v2:{epoch}:{lo_id}:{hi_id}".encode("ascii")
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"mesh-iot-cryptoguard-link-v2",
            info=info,
        ).derive(ecdh_ss)

    def snapshot_state(self) -> Tuple[int, bytes, Dict[int, bytes]]:
        """Return a copy of current chaining state and active epoch secrets for FS/PCS audits."""
        return self.current_epoch, bytes(self._chaining_key), dict(self._epoch_secrets)


class GroupRekeyDistributor:
    """
    Issues signed EpochRekeyNotices and wraps per-member X25519+ChaCha20-Poly1305
    epoch secrets exclusively for active, non-revoked mesh members.
    """

    def __init__(
        self,
        coordinator_identity: MeshIdentityManager,
        revocation_list: NodeRevocationList,
        member_x25519_pubs: Optional[Dict[int, bytes]] = None,
    ) -> None:
        self.coordinator = coordinator_identity
        self.revocation_list = revocation_list
        self.member_x25519_pubs: Dict[int, bytes] = dict(member_x25519_pubs or {})

    def register_member(self, node_id: int, x25519_pub: bytes) -> None:
        validate_x25519_public_bytes(x25519_pub)
        self.member_x25519_pubs[node_id] = x25519_pub

    @staticmethod
    def _wrap_key_for_member(
        ecdh_shared: bytes, target_node_id: int, epoch: int
    ) -> Tuple[bytes, bytes]:
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=44,
            salt=b"mesh-group-rekey-wrap-v2",
            info=f"member:{target_node_id}:epoch:{epoch}".encode("ascii"),
        ).derive(ecdh_shared)
        return okm[:32], okm[32:]

    def issue_group_rekey(
        self,
        new_epoch: int,
        epoch_secret: Optional[bytes] = None,
        flags: int = 0,
    ) -> Tuple[bytes, bytes, Dict[int, EpochKeyEnvelope]]:
        """
        Generate (or distribute) a fresh 32-byte group epoch secret and signed
        EpochRekeyNotice, wrapping envelopes only for non-revoked members.
        Returns (signed_notice_bytes, epoch_secret, {node_id: EpochKeyEnvelope}).
        """
        secret = epoch_secret if epoch_secret is not None else os.urandom(32)
        if len(secret) != 32:
            raise ValueError("epoch_secret must be 32 bytes")
        eph_sk = X25519PrivateKey.generate()
        eph_pub = eph_sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        notice_bytes = EpochRekeyCodec.sign_rekey(
            issuer_identity=self.coordinator,
            new_epoch=new_epoch,
            ephemeral_x25519_pub=eph_pub,
            flags=flags,
        )

        envelopes: Dict[int, EpochKeyEnvelope] = {}
        for nid, member_pub in self.member_x25519_pubs.items():
            if self.revocation_list.is_revoked(nid, new_epoch):
                continue
            ss = x25519_dh_checked(eph_sk, member_pub)
            wrap_key, nonce = self._wrap_key_for_member(ss, nid, new_epoch)
            aad = struct.pack("!IIH", self.coordinator.node_id, nid, new_epoch)
            ct = ChaCha20Poly1305(wrap_key).encrypt(nonce, secret, aad)
            envelopes[nid] = EpochKeyEnvelope(
                target_node_id=nid,
                epoch=new_epoch,
                sender_ephemeral_pub=eph_pub,
                ciphertext=ct,
            )
        return notice_bytes, secret, envelopes

    @staticmethod
    def unwrap_envelope(
        envelope: EpochKeyEnvelope,
        coordinator_id: int,
        member_x25519_sk: X25519PrivateKey,
    ) -> bytes:
        """Unwrap and authenticate a member's EpochKeyEnvelope using its X25519 secret key."""
        ss = x25519_dh_checked(member_x25519_sk, envelope.sender_ephemeral_pub)
        wrap_key, nonce = GroupRekeyDistributor._wrap_key_for_member(
            ss, envelope.target_node_id, envelope.epoch
        )
        aad = struct.pack("!IIH", coordinator_id, envelope.target_node_id, envelope.epoch)
        try:
            return ChaCha20Poly1305(wrap_key).decrypt(nonce, envelope.ciphertext, aad)
        except InvalidTag as exc:
            raise ValueError("EpochKeyEnvelope authentication failed") from exc
