"""
Dual-Layer Mesh Cryptographic Primitives:
- RFC 8032 Ed25519 node identity signatures
- RFC 7748 X25519 pairwise neighbor link key agreement
- RFC 5869 HKDF-SHA256 domain-separated E2E & link key schedules
- RFC 8152 / 8439 / 5116 E2E AEAD + 16-byte Hop-Link HMAC-SHA256 binding
"""

from __future__ import annotations

import hmac
import hashlib
from dataclasses import dataclass
from typing import Dict, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from mesh_iot_cryptoguard.models import (
    AEAD_TAG_LEN,
    E2E_HEADER_STRUCT,
    HOP_HEADER_STRUCT,
    HOP_MAC_LEN,
    MESH_PROTOCOL_VERSION,
    NONCE_MASK_12_STRUCT,
    E2EHeader,
    HopHeader,
    MeshCipherId,
)

# Minimum wire length: E2E header (22) + Hop header (10) + AEAD tag (16) + Hop MAC (16)
MIN_MESH_FRAME_LEN: int = E2E_HEADER_STRUCT.size + HOP_HEADER_STRUCT.size + AEAD_TAG_LEN + HOP_MAC_LEN
_HEADER_OFFSET_HOP: int = E2E_HEADER_STRUCT.size
_PAYLOAD_OFFSET: int = E2E_HEADER_STRUCT.size + HOP_HEADER_STRUCT.size

# Canonical RFC 7748 Section 6.1 Curve25519 low-order / torsion points (little-endian 32 B)
_RFC7748_LOW_ORDER_POINTS: frozenset[bytes] = frozenset(
    {
        b"\x00" * 32,
        b"\x01" + b"\x00" * 31,
        bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224e3dd08f5730"),
        bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    }
)


def validate_x25519_public_bytes(pub_bytes: bytes) -> X25519PublicKey:
    """
    Validate a 32-byte X25519 public key against RFC 7748 Section 6.1 small-subgroup
    torsion points (masking bit 255 as required by X25519 decoding).
    """
    if len(pub_bytes) != 32:
        raise ValueError("X25519 public key must be 32 bytes")
    masked = bytearray(pub_bytes)
    masked[31] &= 0x7F
    canonical = bytes(masked)
    if pub_bytes in _RFC7748_LOW_ORDER_POINTS or canonical in _RFC7748_LOW_ORDER_POINTS:
        raise ValueError("Rejected RFC 7748 small-subgroup / low-order X25519 public key")
    return X25519PublicKey.from_public_bytes(pub_bytes)


def x25519_dh_checked(priv_key: X25519PrivateKey, peer_pub_bytes: bytes) -> bytes:
    """Execute X25519 ECDH with pre-exchange torsion validation and constant-time zero check."""
    peer_pk = validate_x25519_public_bytes(peer_pub_bytes)
    shared_secret = priv_key.exchange(peer_pk)
    if hmac.compare_digest(shared_secret, b"\x00" * 32):
        raise ValueError("Rejected RFC 7748 all-zero X25519 shared secret")
    return shared_secret


def _make_aead_instance(cipher_id: MeshCipherId, key: bytes):
    if cipher_id == MeshCipherId.AES_128_CCM:
        return AESCCM(key, tag_length=AEAD_TAG_LEN)
    if cipher_id == MeshCipherId.AES_256_GCM:
        return AESGCM(key)
    if cipher_id == MeshCipherId.CHACHA20_POLY1305:
        return ChaCha20Poly1305(key)
    raise ValueError(f"Unsupported MeshCipherId: {cipher_id}")


def _cipher_key_and_nonce_len(cipher_id: MeshCipherId) -> Tuple[int, int]:
    if cipher_id == MeshCipherId.AES_128_CCM:
        return 16, 13
    if cipher_id in (MeshCipherId.AES_256_GCM, MeshCipherId.CHACHA20_POLY1305):
        return 32, 12
    raise ValueError(f"Unsupported MeshCipherId: {cipher_id}")


@dataclass(frozen=True)
class E2ESessionMaterial:
    """Per-(src, dst, epoch) end-to-end AEAD key and deterministic static IV."""

    src_id: int
    dst_id: int
    epoch: int
    cipher_id: MeshCipherId
    key: bytes
    static_iv: bytes
    _aead: object

    def build_nonce(self, seq_num: int) -> bytes:
        if seq_num < 0 or seq_num >= (1 << 64):
            raise ValueError("seq_num must fit in unsigned 64-bit integer")
        mask12 = NONCE_MASK_12_STRUCT.pack(self.epoch & 0xFFFF, 0, seq_num)
        mask = (b"\x00" + mask12) if len(self.static_iv) == 13 else mask12
        return bytes(a ^ b for a, b in zip(self.static_iv, mask))


class MeshIdentityManager:
    """Manages Ed25519 node identity, X25519 link keys, and HKDF-SHA256 E2E schedules."""

    def __init__(self, node_id: int) -> None:
        self.node_id = node_id
        self._ed_sk = Ed25519PrivateKey.generate()
        self._ed_pk = self._ed_sk.public_key()
        self._x_sk = X25519PrivateKey.generate()
        self._x_pk = self._x_sk.public_key()

    @property
    def ed25519_public_bytes(self) -> bytes:
        return self._ed_pk.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @property
    def x25519_public_bytes(self) -> bytes:
        return self._x_pk.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @property
    def x25519_private_key(self) -> X25519PrivateKey:
        return self._x_sk

    def sign_identity(self, message: bytes) -> bytes:
        return self._ed_sk.sign(message)

    @staticmethod
    def verify_identity(ed25519_pub_bytes: bytes, message: bytes, signature: bytes) -> bool:
        try:
            pub = Ed25519PublicKey.from_public_bytes(ed25519_pub_bytes)
            pub.verify(signature, message)
            return True
        except (ValueError, InvalidSignature):
            return False

    def derive_pairwise_link_key(self, peer_id: int, peer_x25519_pub_bytes: bytes) -> bytes:
        """Derive symmetric 256-bit Hop-Link MAC key sorted by canonical (lo_id, hi_id)."""
        shared_secret = x25519_dh_checked(self._x_sk, peer_x25519_pub_bytes)
        lo_id, hi_id = sorted((self.node_id, peer_id))
        info = f"mesh-link-v1:{lo_id}:{hi_id}".encode("ascii")
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"mesh-iot-cryptoguard-link-salt",
            info=info,
        ).derive(shared_secret)

    @staticmethod
    def derive_e2e_material(
        root_secret: bytes,
        src_id: int,
        dst_id: int,
        epoch: int,
        cipher_id: MeshCipherId,
    ) -> E2ESessionMaterial:
        """Derive domain-separated E2E AEAD key and static IV for (src, dst, epoch)."""
        key_len, nonce_len = _cipher_key_and_nonce_len(cipher_id)
        info = f"mesh-e2e-v1:{int(cipher_id):#06x}:{src_id}:{dst_id}:{epoch}".encode("ascii")
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=key_len + nonce_len,
            salt=b"mesh-iot-cryptoguard-e2e-salt",
            info=info,
        ).derive(root_secret)
        key = okm[:key_len]
        static_iv = okm[key_len:]
        return E2ESessionMaterial(
            src_id=src_id,
            dst_id=dst_id,
            epoch=epoch,
            cipher_id=cipher_id,
            key=key,
            static_iv=static_iv,
            _aead=_make_aead_instance(cipher_id, key),
        )


class DualLayerMeshCodec:
    """
    Constructs and verifies dual-layer mesh wire frames:
      [E2EHeader (22B)] [HopHeader (10B)] [E2E Ciphertext + 16B AEAD Tag] [16B Hop-Link MAC]
    """

    @staticmethod
    def compute_hop_mac(link_key: bytes, frame_without_mac: bytes) -> bytes:
        return hmac.new(link_key, frame_without_mac, hashlib.sha256).digest()[:HOP_MAC_LEN]

    @classmethod
    def seal_frame(
        cls,
        e2e_material: E2ESessionMaterial,
        seq_num: int,
        prev_hop: int,
        next_hop: int,
        hop_count: int,
        ttl: int,
        plaintext: bytes,
        link_key: bytes,
    ) -> bytes:
        e2e_hdr = E2EHeader(
            version=MESH_PROTOCOL_VERSION,
            cipher_id=e2e_material.cipher_id,
            src_id=e2e_material.src_id,
            dst_id=e2e_material.dst_id,
            epoch=e2e_material.epoch,
            seq_num=seq_num,
        ).pack()
        hop_hdr = HopHeader(
            prev_hop=prev_hop,
            next_hop=next_hop,
            hop_count=hop_count,
            ttl=ttl,
        ).pack()
        nonce = e2e_material.build_nonce(seq_num)
        ct_and_tag = e2e_material._aead.encrypt(nonce, plaintext, e2e_hdr)
        body = e2e_hdr + hop_hdr + ct_and_tag
        return body + cls.compute_hop_mac(link_key, body)

    @classmethod
    def parse_headers(cls, frame: bytes) -> Tuple[E2EHeader, HopHeader]:
        if len(frame) < MIN_MESH_FRAME_LEN:
            raise ValueError("Frame shorter than minimum dual-layer wire size")
        e2e_hdr = E2EHeader.unpack(frame)
        hop_hdr = HopHeader.unpack(frame, offset=_HEADER_OFFSET_HOP)
        return e2e_hdr, hop_hdr

    @classmethod
    def verify_hop_mac(cls, link_key: bytes, frame: bytes) -> bool:
        if len(frame) < MIN_MESH_FRAME_LEN:
            return False
        body = frame[:-HOP_MAC_LEN]
        tag = frame[-HOP_MAC_LEN:]
        expected = cls.compute_hop_mac(link_key, body)
        return hmac.compare_digest(tag, expected)

    @classmethod
    def rewrap_hop(
        cls,
        frame: bytes,
        next_link_key: bytes,
        new_prev_hop: int,
        new_next_hop: int,
        new_hop_count: int,
        new_ttl: int,
    ) -> bytes:
        """Update mutable hop fields and recompute Hop-Link MAC without touching E2E payload."""
        e2e_hdr_bytes = frame[:_HEADER_OFFSET_HOP]
        ct_and_tag = frame[_PAYLOAD_OFFSET:-HOP_MAC_LEN]
        new_hop_bytes = HopHeader(
            prev_hop=new_prev_hop,
            next_hop=new_next_hop,
            hop_count=new_hop_count,
            ttl=new_ttl,
        ).pack()
        body = e2e_hdr_bytes + new_hop_bytes + ct_and_tag
        return body + cls.compute_hop_mac(next_link_key, body)

    @classmethod
    def open_e2e(cls, e2e_material: E2ESessionMaterial, frame: bytes) -> bytes:
        e2e_hdr_bytes = frame[:_HEADER_OFFSET_HOP]
        e2e_hdr = E2EHeader.unpack(e2e_hdr_bytes)
        ct_and_tag = frame[_PAYLOAD_OFFSET:-HOP_MAC_LEN]
        nonce = e2e_material.build_nonce(e2e_hdr.seq_num)
        return e2e_material._aead.decrypt(nonce, ct_and_tag, e2e_hdr_bytes)
