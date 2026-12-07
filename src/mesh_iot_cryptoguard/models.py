"""
Wire schemas, cryptographic constants, and telemetry models for Mesh-IoT-CryptoGuard.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Dict, Optional, Tuple


MESH_PROTOCOL_VERSION: int = 0x0100
E2E_HEADER_STRUCT = struct.Struct("!HHIIHQ")  # version, cipher_id, src_id, dst_id, epoch, seq_num (22 B)
HOP_HEADER_STRUCT = struct.Struct("!IIBB")    # prev_hop, next_hop, hop_count, ttl (10 B)
NONCE_MASK_12_STRUCT = struct.Struct("!HHQ")  # epoch (2 B) || zero (2 B) || seq_num (8 B) = 12 B
HOP_MAC_LEN: int = 16
AEAD_TAG_LEN: int = 16
MAX_MESH_HOPS: int = 16

HOP_ACK_MAGIC: bytes = b"MACK"
HOP_ACK_STRUCT = struct.Struct("!4sIIHQ16s")  # magic, ack_src, ack_dst, epoch, seq_num, mac16 (38 B)
QUARANTINE_NOTICE_MAGIC: bytes = b"MQNT"
QUARANTINE_NOTICE_STRUCT = struct.Struct("!4sIIQ64s")  # magic, reporter_id, suspect_id, ts_ns, ed25519_sig (84 B)


class TransportMode(str, Enum):
    """Isolated kernel IPC transports for multi-hop mesh daemons."""

    AF_UNIX_DGRAM = "af_unix_dgram"
    LOOPBACK_UDP = "loopback_udp"


class MeshCipherId(IntEnum):
    """Supported end-to-end AEAD suites for constrained and broadband IoT mesh nodes."""

    AES_128_CCM = 0x0001       # RFC 8152 COSE / IEEE 802.15.4 baseline (16-byte key, 13-byte nonce)
    AES_256_GCM = 0x1302       # RFC 5116 / NIST SP 800-38D (32-byte key, 12-byte nonce)
    CHACHA20_POLY1305 = 0x1303 # RFC 8439 (32-byte key, 12-byte nonce)


class DropReason(str, Enum):
    """Deterministic packet and join admission outcomes."""

    ACCEPTED = "ACCEPTED"
    FORWARDED = "FORWARDED"
    MALFORMED_FRAME = "MALFORMED_FRAME"
    TTL_EXPIRED = "TTL_EXPIRED"
    HOP_LIMIT_EXCEEDED = "HOP_LIMIT_EXCEEDED"
    HOP_MONOTONICITY_VIOLATION = "HOP_MONOTONICITY_VIOLATION"
    DUPLICATE_SEQ_LOOP = "DUPLICATE_SEQ_LOOP"
    HOP_LINK_MAC_INVALID = "HOP_LINK_MAC_INVALID"
    E2E_AEAD_TAG_INVALID = "E2E_AEAD_TAG_INVALID"
    UNTRUSTED_RELAY = "UNTRUSTED_RELAY"
    QUARANTINED_RELAY = "QUARANTINED_RELAY"
    SYBIL_RATE_LIMITED = "SYBIL_RATE_LIMITED"
    SYBIL_COOKIE_INVALID = "SYBIL_COOKIE_INVALID"
    SYBIL_SIG_INVALID = "SYBIL_SIG_INVALID"


@dataclass(frozen=True)
class E2EHeader:
    """Immutable end-to-end mesh header authenticated as AEAD Associated Data."""

    version: int
    cipher_id: MeshCipherId
    src_id: int
    dst_id: int
    epoch: int
    seq_num: int

    def pack(self) -> bytes:
        return E2E_HEADER_STRUCT.pack(
            self.version,
            int(self.cipher_id),
            self.src_id,
            self.dst_id,
            self.epoch,
            self.seq_num,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> E2EHeader:
        if len(raw) < E2E_HEADER_STRUCT.size:
            raise ValueError("Buffer too short for E2EHeader")
        version, cipher_raw, src_id, dst_id, epoch, seq_num = E2E_HEADER_STRUCT.unpack_from(raw, 0)
        return cls(
            version=version,
            cipher_id=MeshCipherId(cipher_raw),
            src_id=src_id,
            dst_id=dst_id,
            epoch=epoch,
            seq_num=seq_num,
        )


@dataclass(frozen=True)
class HopHeader:
    """Mutable per-hop routing header protected by pairwise Hop-Link HMAC-SHA256."""

    prev_hop: int
    next_hop: int
    hop_count: int
    ttl: int

    def pack(self) -> bytes:
        return HOP_HEADER_STRUCT.pack(self.prev_hop, self.next_hop, self.hop_count, self.ttl)

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> HopHeader:
        if len(raw) - offset < HOP_HEADER_STRUCT.size:
            raise ValueError("Buffer too short for HopHeader")
        prev_hop, next_hop, hop_count, ttl = HOP_HEADER_STRUCT.unpack_from(raw, offset)
        return cls(prev_hop=prev_hop, next_hop=next_hop, hop_count=hop_count, ttl=ttl)


@dataclass(frozen=True)
class MeshForwardDecision:
    """Result of intermediate relay or destination admission processing."""

    accepted: bool
    reason: DropReason
    hop_mac_verified: bool = False
    e2e_aead_invoked: bool = False
    quarantined_neighbor: Optional[int] = None
    plaintext: Optional[bytes] = None
    wire_frame: Optional[bytes] = None


@dataclass(frozen=True)
class JoinRequest:
    """Mesh neighbor join frame carrying an Ed25519 identity signature and stateless cookie."""

    node_id: int
    ed25519_pub: bytes
    nonce: bytes
    cookie: bytes
    signature: bytes


@dataclass(frozen=True)
class JoinAdmissionDecision:
    """Outcome of pre-Ed25519 Sybil guard and identity verification."""

    accepted: bool
    reason: DropReason
    ed25519_invoked: bool


@dataclass
class MeshNodeTelemetry:
    """Cumulative per-node security and efficiency counters."""

    frames_rx: int = 0
    frames_forwarded: int = 0
    frames_delivered_e2e: int = 0
    dropped_pre_aead_loop: int = 0
    dropped_pre_aead_hop_mac: int = 0
    dropped_pre_aead_monotonicity: int = 0
    dropped_pre_aead_quarantined: int = 0
    dropped_e2e_tag_invalid: int = 0
    e2e_aead_invocations: int = 0
    relays_quarantined: int = 0
    sybil_blocked_pre_ed25519: int = 0
    ed25519_invocations: int = 0
    drop_breakdown: Dict[str, int] = field(default_factory=dict)

    def record_drop(self, reason: DropReason) -> None:
        key = reason.value
        self.drop_breakdown[key] = self.drop_breakdown.get(key, 0) + 1


@dataclass(frozen=True)
class HopAckFrame:
    """Authenticated pairwise Hop-Link ARQ acknowledgement frame (38 B)."""

    ack_src: int
    ack_dst: int
    epoch: int
    seq_num: int
    mac: bytes

    def pack(self) -> bytes:
        if len(self.mac) != HOP_MAC_LEN:
            raise ValueError("HopAckFrame MAC must be 16 bytes")
        return HOP_ACK_STRUCT.pack(
            HOP_ACK_MAGIC,
            self.ack_src,
            self.ack_dst,
            self.epoch,
            self.seq_num,
            self.mac,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> HopAckFrame:
        if len(raw) != HOP_ACK_STRUCT.size:
            raise ValueError("Invalid HopAckFrame length")
        magic, ack_src, ack_dst, epoch, seq_num, mac = HOP_ACK_STRUCT.unpack(raw)
        if magic != HOP_ACK_MAGIC:
            raise ValueError("Invalid HopAckFrame magic")
        return cls(
            ack_src=ack_src,
            ack_dst=ack_dst,
            epoch=epoch,
            seq_num=seq_num,
            mac=mac,
        )


@dataclass(frozen=True)
class QuarantineNotice:
    """Ed25519-signed cross-node quarantine propagation control frame (84 B)."""

    reporter_id: int
    suspect_id: int
    timestamp_ns: int
    signature: bytes

    def signed_body(self) -> bytes:
        return struct.pack("!4sIIQ", QUARANTINE_NOTICE_MAGIC, self.reporter_id, self.suspect_id, self.timestamp_ns)

    def pack(self) -> bytes:
        if len(self.signature) != 64:
            raise ValueError("Ed25519 signature must be 64 bytes")
        return QUARANTINE_NOTICE_STRUCT.pack(
            QUARANTINE_NOTICE_MAGIC,
            self.reporter_id,
            self.suspect_id,
            self.timestamp_ns,
            self.signature,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> QuarantineNotice:
        if len(raw) != QUARANTINE_NOTICE_STRUCT.size:
            raise ValueError("Invalid QuarantineNotice length")
        magic, reporter_id, suspect_id, ts_ns, sig = QUARANTINE_NOTICE_STRUCT.unpack(raw)
        if magic != QUARANTINE_NOTICE_MAGIC:
            raise ValueError("Invalid QuarantineNotice magic")
        return cls(
            reporter_id=reporter_id,
            suspect_id=suspect_id,
            timestamp_ns=ts_ns,
            signature=sig,
        )


@dataclass(frozen=True)
class ChannelModelConfig:
    """Stochastic wireless link loss, Gilbert-Elliott burst fade, and CSMA/CA collision profile."""

    mode: str = "gilbert_elliott"
    bernoulli_loss: float = 0.0
    p_good_to_bad: float = 0.05
    p_bad_to_good: float = 0.45
    loss_in_good: float = 0.005
    loss_in_bad: float = 0.50
    collision_prob: float = 0.0
    cca_busy_prob: float = 0.0
    mac_min_be: int = 3
    mac_max_be: int = 5
    mac_max_csma_backoffs: int = 4
    unit_backoff_us: float = 320.0
    jitter_mean_us: float = 0.0
    jitter_std_us: float = 0.0
    ack_loss_prob: float = 0.0
    seed: int = 42
    apply_real_delay: bool = False


@dataclass(frozen=True)
class DaemonStressReport:
    """Empirical metrics from an isolated multi-hop daemon stress execution."""

    transport_mode: str
    arq_enabled: bool
    total_sent: int
    delivered: int
    pdr_pct: float
    hop_arq_retries: int
    ack_timeouts: int
    spoofed_acks_rejected: int
    channel_drops: int
    csma_collisions: int
    csma_backoffs: int
    simulated_airtime_backoff_us: float
    pre_aead_replays_blocked: int
    quarantined_relays: Tuple[int, ...]
    quarantine_notices_verified: int
    quarantine_notices_forged_rejected: int
    false_positive_quarantines: int
    wall_ms: float
    throughput_fps: float
    latency_p50_us: float
    latency_p95_us: float
    latency_p99_us: float
