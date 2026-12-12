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
EPOCH_REKEY_MAGIC: bytes = b"MRKY"
EPOCH_REKEY_STRUCT = struct.Struct("!4sIHHQ32s64s")  # magic, issuer_id, new_epoch, flags, ts_ns, eph_x25519_pub, ed25519_sig (116 B)
NODE_REVOCATION_MAGIC: bytes = b"MNRV"
NODE_REVOCATION_STRUCT = struct.Struct("!4sIIHIHQ64s")  # magic, issuer_id, revoked_id, eff_epoch, crl_seq, reason_code, ts_ns, ed25519_sig (92 B)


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
    REVOKED_NODE = "REVOKED_NODE"
    STALE_EPOCH_KEY = "STALE_EPOCH_KEY"
    EPOCH_REKEY_REJECTED = "EPOCH_REKEY_REJECTED"
    INVALID_X25519_KEY = "INVALID_X25519_KEY"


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
    dropped_revoked_node: int = 0
    dropped_stale_epoch: int = 0
    epoch_rotations: int = 0
    rekey_notices_verified: int = 0
    rekey_notices_forged_rejected: int = 0
    revocation_notices_verified: int = 0
    revocation_notices_forged_rejected: int = 0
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


@dataclass(frozen=True)
class RevocationEntry:
    """Authoritative revocation metadata for a compromised or decommissioned mesh node."""

    node_id: int
    effective_epoch: int
    crl_seq: int
    reason_code: int
    timestamp_ns: int


@dataclass(frozen=True)
class EpochKeyEnvelope:
    """Per-member X25519+HKDF+ChaCha20-Poly1305 wrapped epoch secret excluding revoked nodes."""

    target_node_id: int
    epoch: int
    sender_ephemeral_pub: bytes
    ciphertext: bytes


@dataclass(frozen=True)
class EpochRekeyNotice:
    """Ed25519-signed X25519 epoch evolution announcement control frame (116 B)."""

    issuer_id: int
    new_epoch: int
    flags: int
    timestamp_ns: int
    ephemeral_x25519_pub: bytes
    signature: bytes

    def signed_body(self) -> bytes:
        return struct.pack(
            "!4sIHHQ32s",
            EPOCH_REKEY_MAGIC,
            self.issuer_id,
            self.new_epoch,
            self.flags,
            self.timestamp_ns,
            self.ephemeral_x25519_pub,
        )

    def pack(self) -> bytes:
        if len(self.ephemeral_x25519_pub) != 32:
            raise ValueError("ephemeral_x25519_pub must be 32 bytes")
        if len(self.signature) != 64:
            raise ValueError("Ed25519 signature must be 64 bytes")
        return EPOCH_REKEY_STRUCT.pack(
            EPOCH_REKEY_MAGIC,
            self.issuer_id,
            self.new_epoch,
            self.flags,
            self.timestamp_ns,
            self.ephemeral_x25519_pub,
            self.signature,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> EpochRekeyNotice:
        if len(raw) != EPOCH_REKEY_STRUCT.size:
            raise ValueError("Invalid EpochRekeyNotice length")
        magic, issuer_id, new_epoch, flags, ts_ns, eph_pub, sig = EPOCH_REKEY_STRUCT.unpack(raw)
        if magic != EPOCH_REKEY_MAGIC:
            raise ValueError("Invalid EpochRekeyNotice magic")
        return cls(
            issuer_id=issuer_id,
            new_epoch=new_epoch,
            flags=flags,
            timestamp_ns=ts_ns,
            ephemeral_x25519_pub=eph_pub,
            signature=sig,
        )


@dataclass(frozen=True)
class NodeRevocationNotice:
    """Ed25519-signed monotonic Node Revocation List (NRL) update control frame (92 B)."""

    issuer_id: int
    revoked_node_id: int
    effective_epoch: int
    crl_seq: int
    reason_code: int
    timestamp_ns: int
    signature: bytes

    def signed_body(self) -> bytes:
        return struct.pack(
            "!4sIIHIHQ",
            NODE_REVOCATION_MAGIC,
            self.issuer_id,
            self.revoked_node_id,
            self.effective_epoch,
            self.crl_seq,
            self.reason_code,
            self.timestamp_ns,
        )

    def pack(self) -> bytes:
        if len(self.signature) != 64:
            raise ValueError("Ed25519 signature must be 64 bytes")
        return NODE_REVOCATION_STRUCT.pack(
            NODE_REVOCATION_MAGIC,
            self.issuer_id,
            self.revoked_node_id,
            self.effective_epoch,
            self.crl_seq,
            self.reason_code,
            self.timestamp_ns,
            self.signature,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> NodeRevocationNotice:
        if len(raw) != NODE_REVOCATION_STRUCT.size:
            raise ValueError("Invalid NodeRevocationNotice length")
        magic, issuer_id, rev_id, eff_epoch, crl_seq, reason_code, ts_ns, sig = (
            NODE_REVOCATION_STRUCT.unpack(raw)
        )
        if magic != NODE_REVOCATION_MAGIC:
            raise ValueError("Invalid NodeRevocationNotice magic")
        return cls(
            issuer_id=issuer_id,
            revoked_node_id=rev_id,
            effective_epoch=eff_epoch,
            crl_seq=crl_seq,
            reason_code=reason_code,
            timestamp_ns=ts_ns,
            signature=sig,
        )


@dataclass(frozen=True)
class EpochStressReport:
    """Empirical metrics from a live key-evolving epoch rotation and revocation daemon run."""

    transport_mode: str
    total_sent: int
    delivered: int
    pdr_pct: float
    epochs_traversed: Tuple[int, ...]
    revoked_node_id: int
    revoked_frames_blocked: int
    stale_epoch_frames_blocked: int
    rekey_notices_verified: int
    rekey_notices_forged_rejected: int
    revocation_notices_verified: int
    revocation_notices_forged_rejected: int
    wall_ms: float
    throughput_fps: float
    latency_p50_us: float
    latency_p99_us: float


@dataclass(frozen=True)
class QuantileVarianceSummary:
    """Nonparametric latency dispersion, tail amplification, and Student-t 95% CI."""

    sample_count: int
    mean_us: float
    stdev_us: float
    cv: float
    min_us: float
    p25_us: float
    p50_us: float
    p75_us: float
    iqr_us: float
    p95_us: float
    p99_us: float
    max_us: float
    ci95_low_us: float
    ci95_high_us: float
    tail_amplification_ratio: float
    mean_throughput_mib_s: float = 0.0


@dataclass(frozen=True)
class TopologyScalePoint:
    """Empirical metrics from a 16-128 node multi-topology mesh scale sweep."""

    topology: str
    num_nodes: int
    num_edges: int
    avg_degree: float
    primary_hops: int
    rerouted_hops: int
    setup_ms: float
    delivery_wall_ms: float
    throughput_fps: float
    pdr_pct: float
    pre_aead_replays_blocked: int
    quarantined_relay: Optional[int]
    latency_summary: QuantileVarianceSummary


@dataclass(frozen=True)
class ThreadScalePoint:
    """Empirical metrics from concurrent multi-worker mesh forwarding contention sweeps."""

    worker_threads: int
    num_nodes: int
    total_frames: int
    wall_ms: float
    aggregate_fps: float
    delivered: int
    pre_aead_blocked: int
    latency_summary: QuantileVarianceSummary


@dataclass(frozen=True)
class SecurityInvariantResult:
    """Outcome of a deterministic property-based protocol security invariant audit."""

    invariant_id: str
    title: str
    rfc_reference: str
    passed: bool
    trials_executed: int
    detail: str


@dataclass(frozen=True)
class SecurityProofAuditReport:
    """Summary of all 8 formal cryptographic and routing security invariants."""

    total_invariants: int
    passed_invariants: int
    all_passed: bool
    results: Tuple[SecurityInvariantResult, ...]
