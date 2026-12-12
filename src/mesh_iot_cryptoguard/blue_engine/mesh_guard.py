"""
Stateful Mesh Defense Engine:
- O(1) Bounded Loop & Replay Deduplication Cache (pre-E2E-AEAD)
- Pre-Ed25519 Stateless Cookie & Token-Bucket Sybil Join Admission Control
- Per-Neighbor Relay Trust Tracker & Autonomous Quarantine
- Defense-in-Depth MeshDefenseNode (Hop-Link MAC + Monotonicity + E2E AEAD)
"""

from __future__ import annotations

import hmac
import hashlib
import struct
import threading
import time
from collections import OrderedDict
from typing import Callable, Dict, Optional, Set, Tuple

from cryptography.exceptions import InvalidTag

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import (
    MIN_MESH_FRAME_LEN,
    DualLayerMeshCodec,
    E2ESessionMaterial,
    MeshIdentityManager,
)
from mesh_iot_cryptoguard.blue_engine.mesh_epochs import NodeRevocationList
from mesh_iot_cryptoguard.models import (
    MAX_MESH_HOPS,
    MESH_PROTOCOL_VERSION,
    DropReason,
    E2EHeader,
    HopHeader,
    JoinAdmissionDecision,
    JoinRequest,
    MeshForwardDecision,
    MeshNodeTelemetry,
)


class TokenBucketLimiter:
    """Monotonic nanosecond token-bucket rate limiter."""

    def __init__(self, burst: float, refill_per_sec: float) -> None:
        if burst <= 0 or refill_per_sec <= 0:
            raise ValueError("burst and refill_per_sec must be positive")
        self.burst = float(burst)
        self.refill_per_sec = float(refill_per_sec)
        self._tokens: Dict[int, float] = {}
        self._last_ns: Dict[int, int] = {}

    def allow(self, key: int, cost: float = 1.0) -> bool:
        now_ns = time.monotonic_ns()
        tokens = self._tokens.get(key, self.burst)
        last = self._last_ns.get(key, now_ns)
        elapsed_s = max(0.0, (now_ns - last) / 1e9)
        tokens = min(self.burst, tokens + elapsed_s * self.refill_per_sec)
        self._last_ns[key] = now_ns
        if tokens >= cost:
            self._tokens[key] = tokens - cost
            return True
        self._tokens[key] = tokens
        return False


class BoundedDedupCache:
    """
    O(1) bounded LRU cache keyed by (src_id, epoch, seq_num) to suppress
    multi-hop broadcast storms, replay loops, and sinkhole hop-count regressions
    strictly before invoking E2E AEAD decryption.
    """

    def __init__(self, max_entries: int = 4096) -> None:
        if max_entries < 16:
            raise ValueError("max_entries must be >= 16")
        self.max_entries = max_entries
        self._entries: OrderedDict[Tuple[int, int, int], int] = OrderedDict()

    def check_and_check_monotonicity(
        self, src_id: int, epoch: int, seq_num: int, hop_count: int
    ) -> Optional[DropReason]:
        key = (src_id, epoch, seq_num)
        prev_min_hop = self._entries.get(key)
        if prev_min_hop is None:
            return None
        if hop_count < prev_min_hop:
            return DropReason.HOP_MONOTONICITY_VIOLATION
        return DropReason.DUPLICATE_SEQ_LOOP

    def commit(self, src_id: int, epoch: int, seq_num: int, hop_count: int) -> None:
        key = (src_id, epoch, seq_num)
        if key in self._entries:
            self._entries.move_to_end(key)
            self._entries[key] = min(self._entries[key], hop_count)
        else:
            if len(self._entries) >= self.max_entries:
                self._entries.popitem(last=False)
            self._entries[key] = hop_count


class SybilJoinLimiter:
    """
    Pre-Ed25519 Sybil Admission Control using a stateless HMAC-SHA256 cookie
    and per-node_id token bucket so forged join floods drop before Curve25519/Ed25519 work.
    """

    def __init__(
        self,
        cookie_secret: bytes,
        burst: float = 8.0,
        refill_per_sec: float = 10.0,
    ) -> None:
        if len(cookie_secret) < 16:
            raise ValueError("cookie_secret must be at least 16 bytes")
        self._cookie_secret = cookie_secret
        self._limiter = TokenBucketLimiter(burst=burst, refill_per_sec=refill_per_sec)

    def issue_cookie(self, node_id: int, ed25519_pub: bytes, nonce: bytes) -> bytes:
        payload = struct.pack("!I", node_id) + ed25519_pub + nonce
        return hmac.new(self._cookie_secret, payload, hashlib.sha256).digest()[:16]

    def verify_join(
        self,
        req: JoinRequest,
        trusted_pub_lookup: Callable[[int], Optional[bytes]],
        telemetry: Optional[MeshNodeTelemetry] = None,
        revocation_list: Optional[NodeRevocationList] = None,
    ) -> JoinAdmissionDecision:
        # 1. Stateless HMAC cookie verification first (zero state/memory allocation against spoofed IDs)
        expected_cookie = self.issue_cookie(req.node_id, req.ed25519_pub, req.nonce)
        if not hmac.compare_digest(req.cookie, expected_cookie):
            if telemetry is not None:
                telemetry.sybil_blocked_pre_ed25519 += 1
                telemetry.record_drop(DropReason.SYBIL_COOKIE_INVALID)
            return JoinAdmissionDecision(
                accepted=False,
                reason=DropReason.SYBIL_COOKIE_INVALID,
                ed25519_invoked=False,
            )

        # 2. Authoritative Node Revocation List check before Ed25519 verification
        if revocation_list is not None and revocation_list.is_revoked(req.node_id):
            if telemetry is not None:
                telemetry.sybil_blocked_pre_ed25519 += 1
                telemetry.dropped_revoked_node += 1
                telemetry.record_drop(DropReason.REVOKED_NODE)
            return JoinAdmissionDecision(
                accepted=False,
                reason=DropReason.REVOKED_NODE,
                ed25519_invoked=False,
            )

        # 2. Trusted identity registry check before allocating per-ID rate state or running Ed25519
        registered_pub = trusted_pub_lookup(req.node_id)
        if registered_pub is None or not hmac.compare_digest(registered_pub, req.ed25519_pub):
            if telemetry is not None:
                telemetry.sybil_blocked_pre_ed25519 += 1
                telemetry.record_drop(DropReason.UNTRUSTED_RELAY)
            return JoinAdmissionDecision(
                accepted=False,
                reason=DropReason.UNTRUSTED_RELAY,
                ed25519_invoked=False,
            )

        # 3. Per-ID rate check on cookie-authenticated, registered identities
        if not self._limiter.allow(req.node_id):
            if telemetry is not None:
                telemetry.sybil_blocked_pre_ed25519 += 1
                telemetry.record_drop(DropReason.SYBIL_RATE_LIMITED)
            return JoinAdmissionDecision(
                accepted=False,
                reason=DropReason.SYBIL_RATE_LIMITED,
                ed25519_invoked=False,
            )

        # 4. Ed25519 signature check (only reached by cookie-valid, registered, rate-admitted nodes)
        if telemetry is not None:
            telemetry.ed25519_invocations += 1
        signed_msg = struct.pack("!I", req.node_id) + req.nonce + req.cookie
        if not MeshIdentityManager.verify_identity(req.ed25519_pub, signed_msg, req.signature):
            if telemetry is not None:
                telemetry.record_drop(DropReason.SYBIL_SIG_INVALID)
            return JoinAdmissionDecision(
                accepted=False,
                reason=DropReason.SYBIL_SIG_INVALID,
                ed25519_invoked=True,
            )
        return JoinAdmissionDecision(
            accepted=True,
            reason=DropReason.ACCEPTED,
            ed25519_invoked=True,
        )


class RelayTrustTracker:
    """Tracks per-neighbor cryptographic and routing anomalies and quarantines rogue relays."""

    def __init__(self, quarantine_threshold: int = 3) -> None:
        if quarantine_threshold < 1:
            raise ValueError("quarantine_threshold must be >= 1")
        self.quarantine_threshold = quarantine_threshold
        self._violations: Dict[int, int] = {}
        self.quarantined: Set[int] = set()

    def record_violation(self, neighbor_id: int) -> bool:
        """Increment violation counter; return True if neighbor newly quarantined."""
        count = self._violations.get(neighbor_id, 0) + 1
        self._violations[neighbor_id] = count
        if count >= self.quarantine_threshold and neighbor_id not in self.quarantined:
            self.quarantined.add(neighbor_id)
            return True
        return False

    def is_quarantined(self, neighbor_id: int) -> bool:
        return neighbor_id in self.quarantined

    def violation_count(self, neighbor_id: int) -> int:
        return self._violations.get(neighbor_id, 0)


class MeshDefenseNode:
    """
    Stateful Blue Engine mesh node enforcing:
      1. Neighbor quarantine short-circuiting
      2. TTL / Hop-limit / Hop-monotonicity validation
      3. Pairwise Hop-Link HMAC-SHA256 verification
      4. O(1) pre-E2E-AEAD loop & replay deduplication
      5. Hop re-wrapping or E2E AEAD decryption
    """

    def __init__(
        self,
        node_id: int,
        max_hops: int = MAX_MESH_HOPS,
        dedup_capacity: int = 4096,
        quarantine_threshold: int = 3,
        revocation_list: Optional[NodeRevocationList] = None,
        min_active_epoch: int = 1,
    ) -> None:
        self.node_id = node_id
        self.max_hops = max_hops
        self.link_keys: Dict[int, bytes] = {}
        self.e2e_keys: Dict[Tuple[int, int], E2ESessionMaterial] = {}
        self.dedup = BoundedDedupCache(max_entries=dedup_capacity)
        self.trust = RelayTrustTracker(quarantine_threshold=quarantine_threshold)
        self.revocation_list = revocation_list
        self.min_active_epoch = max(1, min_active_epoch)
        self.telemetry = MeshNodeTelemetry()
        self._lock = threading.RLock()

    def install_link_key(self, neighbor_id: int, link_key: bytes) -> None:
        with self._lock:
            self.link_keys[neighbor_id] = link_key

    def install_e2e_material(self, material: E2ESessionMaterial) -> None:
        with self._lock:
            self.e2e_keys[(material.src_id, material.epoch)] = material

    def purge_epochs_below(self, min_epoch: int) -> int:
        """Purge retired E2E keys below `min_epoch` for Forward Secrecy."""
        with self._lock:
            self.min_active_epoch = max(self.min_active_epoch, min_epoch)
            stale_keys = [k for k in self.e2e_keys if k[1] < self.min_active_epoch]
            for k in stale_keys:
                self.e2e_keys.pop(k, None)
            return len(stale_keys)

    def evict_revoked_node(self, node_id: int) -> None:
        """Drop link and E2E keys associated with a revoked node and block forwarding."""
        with self._lock:
            self.link_keys.pop(node_id, None)
            revoked_e2e = [k for k in self.e2e_keys if k[0] == node_id]
            for k in revoked_e2e:
                self.e2e_keys.pop(k, None)
            self.trust.quarantined.add(node_id)

    def _validate_incoming_hop(
        self, frame: bytes
    ) -> Tuple[Optional[E2EHeader], Optional[HopHeader], Optional[DropReason], bool, Optional[int]]:
        """Validate framing, revocation, epoch freshness, quarantine, bounds, Hop-Link MAC, and loop cache."""
        if len(frame) < MIN_MESH_FRAME_LEN:
            self.telemetry.record_drop(DropReason.MALFORMED_FRAME)
            return None, None, DropReason.MALFORMED_FRAME, False, None

        try:
            e2e_hdr, hop_hdr = DualLayerMeshCodec.parse_headers(frame)
        except ValueError:
            self.telemetry.record_drop(DropReason.MALFORMED_FRAME)
            return None, None, DropReason.MALFORMED_FRAME, False, None

        if e2e_hdr.version != MESH_PROTOCOL_VERSION or hop_hdr.next_hop != self.node_id:
            self.telemetry.record_drop(DropReason.MALFORMED_FRAME)
            return None, None, DropReason.MALFORMED_FRAME, False, None

        prev_hop = hop_hdr.prev_hop
        if self.revocation_list is not None and (
            self.revocation_list.is_revoked(prev_hop)
            or self.revocation_list.is_revoked(e2e_hdr.src_id)
            or self.revocation_list.is_revoked(e2e_hdr.dst_id)
        ):
            self.telemetry.dropped_revoked_node += 1
            self.telemetry.record_drop(DropReason.REVOKED_NODE)
            return None, None, DropReason.REVOKED_NODE, False, None

        if e2e_hdr.epoch < self.min_active_epoch:
            self.telemetry.dropped_stale_epoch += 1
            self.telemetry.record_drop(DropReason.STALE_EPOCH_KEY)
            return None, None, DropReason.STALE_EPOCH_KEY, False, None

        if self.trust.is_quarantined(prev_hop):
            self.telemetry.dropped_pre_aead_quarantined += 1
            self.telemetry.record_drop(DropReason.QUARANTINED_RELAY)
            return None, None, DropReason.QUARANTINED_RELAY, False, None

        if hop_hdr.ttl <= 0:
            self.telemetry.dropped_pre_aead_monotonicity += 1
            self.telemetry.record_drop(DropReason.TTL_EXPIRED)
            return None, None, DropReason.TTL_EXPIRED, False, None

        if hop_hdr.hop_count == 0 or hop_hdr.hop_count > self.max_hops:
            newly_q = self.trust.record_violation(prev_hop)
            if newly_q:
                self.telemetry.relays_quarantined += 1
            self.telemetry.dropped_pre_aead_monotonicity += 1
            self.telemetry.record_drop(DropReason.HOP_LIMIT_EXCEEDED)
            return None, None, DropReason.HOP_LIMIT_EXCEEDED, False, prev_hop if newly_q else None

        link_key = self.link_keys.get(prev_hop)
        if link_key is None:
            self.telemetry.dropped_pre_aead_hop_mac += 1
            self.telemetry.record_drop(DropReason.UNTRUSTED_RELAY)
            return None, None, DropReason.UNTRUSTED_RELAY, False, None

        if not DualLayerMeshCodec.verify_hop_mac(link_key, frame):
            newly_q = self.trust.record_violation(prev_hop)
            if newly_q:
                self.telemetry.relays_quarantined += 1
            self.telemetry.dropped_pre_aead_hop_mac += 1
            self.telemetry.record_drop(DropReason.HOP_LINK_MAC_INVALID)
            return None, None, DropReason.HOP_LINK_MAC_INVALID, False, prev_hop if newly_q else None

        dup_reason = self.dedup.check_and_check_monotonicity(
            e2e_hdr.src_id, e2e_hdr.epoch, e2e_hdr.seq_num, hop_hdr.hop_count
        )
        if dup_reason is not None:
            if dup_reason == DropReason.HOP_MONOTONICITY_VIOLATION:
                newly_q = self.trust.record_violation(prev_hop)
                if newly_q:
                    self.telemetry.relays_quarantined += 1
                self.telemetry.dropped_pre_aead_monotonicity += 1
                self.telemetry.record_drop(dup_reason)
                return None, None, dup_reason, True, prev_hop if newly_q else None
            self.telemetry.dropped_pre_aead_loop += 1
            self.telemetry.record_drop(dup_reason)
            return None, None, dup_reason, True, None

        return e2e_hdr, hop_hdr, None, True, None

    def process_frame(
        self, frame: bytes, next_hop_resolver: Optional[Callable[[int], Optional[int]]] = None
    ) -> MeshForwardDecision:
        """
        Process an incoming mesh frame either for E2E local delivery (dst_id == self.node_id)
        or authenticated relay forwarding (rewrapping HopHeader + Hop-Link MAC).
        """
        with self._lock:
            return self._process_frame_locked(frame, next_hop_resolver)

    def _process_frame_locked(
        self, frame: bytes, next_hop_resolver: Optional[Callable[[int], Optional[int]]] = None
    ) -> MeshForwardDecision:
        self.telemetry.frames_rx += 1
        e2e_hdr, hop_hdr, err_reason, hop_verified, newly_q = self._validate_incoming_hop(frame)
        if err_reason is not None or e2e_hdr is None or hop_hdr is None:
            return MeshForwardDecision(
                accepted=False,
                reason=err_reason or DropReason.MALFORMED_FRAME,
                hop_mac_verified=hop_verified,
                e2e_aead_invoked=False,
                quarantined_neighbor=newly_q,
            )

        # Destination node: verify E2E AEAD before committing dedup state
        if e2e_hdr.dst_id == self.node_id:
            mat = self.e2e_keys.get((e2e_hdr.src_id, e2e_hdr.epoch))
            if mat is None:
                self.telemetry.dropped_e2e_tag_invalid += 1
                self.telemetry.record_drop(DropReason.E2E_AEAD_TAG_INVALID)
                return MeshForwardDecision(
                    accepted=False,
                    reason=DropReason.E2E_AEAD_TAG_INVALID,
                    hop_mac_verified=True,
                    e2e_aead_invoked=False,
                )
            self.telemetry.e2e_aead_invocations += 1
            try:
                plaintext = DualLayerMeshCodec.open_e2e(mat, frame)
            except InvalidTag:
                newly_q_e2e = self.trust.record_violation(hop_hdr.prev_hop)
                if newly_q_e2e:
                    self.telemetry.relays_quarantined += 1
                self.telemetry.dropped_e2e_tag_invalid += 1
                self.telemetry.record_drop(DropReason.E2E_AEAD_TAG_INVALID)
                return MeshForwardDecision(
                    accepted=False,
                    reason=DropReason.E2E_AEAD_TAG_INVALID,
                    hop_mac_verified=True,
                    e2e_aead_invoked=True,
                    quarantined_neighbor=hop_hdr.prev_hop if newly_q_e2e else None,
                )

            self.dedup.commit(e2e_hdr.src_id, e2e_hdr.epoch, e2e_hdr.seq_num, hop_hdr.hop_count)
            self.telemetry.frames_delivered_e2e += 1
            return MeshForwardDecision(
                accepted=True,
                reason=DropReason.ACCEPTED,
                hop_mac_verified=True,
                e2e_aead_invoked=True,
                plaintext=plaintext,
            )

        # Relay node: never invokes E2E AEAD, updates HopHeader + outgoing Hop-Link MAC
        if hop_hdr.ttl <= 1 or hop_hdr.hop_count >= self.max_hops:
            self.telemetry.dropped_pre_aead_monotonicity += 1
            self.telemetry.record_drop(DropReason.TTL_EXPIRED)
            return MeshForwardDecision(
                accepted=False,
                reason=DropReason.TTL_EXPIRED,
                hop_mac_verified=True,
                e2e_aead_invoked=False,
            )

        next_hop = next_hop_resolver(e2e_hdr.dst_id) if next_hop_resolver is not None else None
        if (
            next_hop is None
            or next_hop not in self.link_keys
            or self.trust.is_quarantined(next_hop)
            or (self.revocation_list is not None and self.revocation_list.is_revoked(next_hop))
        ):
            self.telemetry.record_drop(DropReason.UNTRUSTED_RELAY)
            return MeshForwardDecision(
                accepted=False,
                reason=DropReason.UNTRUSTED_RELAY,
                hop_mac_verified=True,
                e2e_aead_invoked=False,
            )

        out_frame = DualLayerMeshCodec.rewrap_hop(
            frame=frame,
            next_link_key=self.link_keys[next_hop],
            new_prev_hop=self.node_id,
            new_next_hop=next_hop,
            new_hop_count=hop_hdr.hop_count + 1,
            new_ttl=hop_hdr.ttl - 1,
        )
        self.dedup.commit(e2e_hdr.src_id, e2e_hdr.epoch, e2e_hdr.seq_num, hop_hdr.hop_count)
        self.telemetry.frames_forwarded += 1
        return MeshForwardDecision(
            accepted=True,
            reason=DropReason.FORWARDED,
            hop_mac_verified=True,
            e2e_aead_invoked=False,
            wire_frame=out_frame,
        )
