"""
Isolated Multi-Hop Mesh Daemon & Authenticated Hop-Link ARQ Engine.

Runs independent selector-driven mesh node daemons bound strictly to:
  - TransportMode.AF_UNIX_DGRAM: private temporary Unix domain sockets
  - TransportMode.LOOPBACK_UDP:  127.0.0.1 ephemeral UDP sockets

Provides:
  - HopAckCodec: 38-byte HMAC-SHA256 authenticated pairwise Hop-Link ARQ ACKs
  - QuarantineNoticeCodec: 84-byte Ed25519-signed cross-node quarantine notices
  - MeshDaemonNode: non-blocking RX selector + asynchronous TX/ARQ retry worker
  - MeshDaemonCluster: self-healing multi-node daemon orchestrator
"""

from __future__ import annotations

import hashlib
import hmac
import os
import queue
import selectors
import shutil
import socket
import struct
import tempfile
import threading
import time
from collections import deque
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import (
    DualLayerMeshCodec,
    E2ESessionMaterial,
    MeshIdentityManager,
)
from mesh_iot_cryptoguard.blue_engine.mesh_epochs import (
    EpochRekeyCodec,
    GroupRekeyDistributor,
    KeyEvolvingEpochSchedule,
    NodeRevocationCodec,
    NodeRevocationList,
)
from mesh_iot_cryptoguard.blue_engine.mesh_guard import MeshDefenseNode
from mesh_iot_cryptoguard.models import (
    EPOCH_REKEY_MAGIC,
    EPOCH_REKEY_STRUCT,
    HOP_ACK_MAGIC,
    HOP_ACK_STRUCT,
    HOP_MAC_LEN,
    NODE_REVOCATION_MAGIC,
    NODE_REVOCATION_STRUCT,
    QUARANTINE_NOTICE_MAGIC,
    QUARANTINE_NOTICE_STRUCT,
    DropReason,
    EpochRekeyNotice,
    HopAckFrame,
    MeshCipherId,
    NodeRevocationNotice,
    QuarantineNotice,
    TransportMode,
)


class HopAckCodec:
    """Constructs and verifies HMAC-SHA256 authenticated 38-byte Hop-Link ACKs."""

    @staticmethod
    def _compute_mac(link_key: bytes, ack_src: int, ack_dst: int, epoch: int, seq_num: int) -> bytes:
        body = struct.pack("!4sIIHQ", HOP_ACK_MAGIC, ack_src, ack_dst, epoch, seq_num)
        return hmac.new(link_key, body, hashlib.sha256).digest()[:HOP_MAC_LEN]

    @classmethod
    def build_ack(
        cls, link_key: bytes, ack_src: int, ack_dst: int, epoch: int, seq_num: int
    ) -> bytes:
        mac = cls._compute_mac(link_key, ack_src, ack_dst, epoch, seq_num)
        return HopAckFrame(
            ack_src=ack_src,
            ack_dst=ack_dst,
            epoch=epoch,
            seq_num=seq_num,
            mac=mac,
        ).pack()

    @classmethod
    def verify_ack(cls, link_key: bytes, raw: bytes) -> Optional[HopAckFrame]:
        try:
            ack = HopAckFrame.unpack(raw)
        except ValueError:
            return None
        expected = cls._compute_mac(link_key, ack.ack_src, ack.ack_dst, ack.epoch, ack.seq_num)
        if not hmac.compare_digest(ack.mac, expected):
            return None
        return ack


class QuarantineNoticeCodec:
    """Signs and verifies Ed25519-authenticated cross-node quarantine notices."""

    @staticmethod
    def sign_notice(
        identity: MeshIdentityManager, suspect_id: int, timestamp_ns: Optional[int] = None
    ) -> bytes:
        ts_ns = time.monotonic_ns() if timestamp_ns is None else timestamp_ns
        body = struct.pack("!4sIIQ", QUARANTINE_NOTICE_MAGIC, identity.node_id, suspect_id, ts_ns)
        sig = identity.sign_identity(body)
        return QuarantineNotice(
            reporter_id=identity.node_id,
            suspect_id=suspect_id,
            timestamp_ns=ts_ns,
            signature=sig,
        ).pack()

    @staticmethod
    def verify_notice(raw: bytes, trusted_pubs: Dict[int, bytes]) -> Optional[QuarantineNotice]:
        try:
            notice = QuarantineNotice.unpack(raw)
        except ValueError:
            return None
        pub = trusted_pubs.get(notice.reporter_id)
        if pub is None:
            return None
        if not MeshIdentityManager.verify_identity(pub, notice.signed_body(), notice.signature):
            return None
        return notice


class MeshDaemonNode:
    """
    Independent selector-driven mesh daemon node operating over isolated
    AF_UNIX SOCK_DGRAM or 127.0.0.1 loopback UDP sockets.
    """

    def __init__(
        self,
        node_id: int,
        identity: MeshIdentityManager,
        defense: MeshDefenseNode,
        transport_mode: TransportMode,
        unix_dir: Optional[str] = None,
        arq_enabled: bool = False,
        max_retries: int = 2,
        ack_timeout_s: float = 0.015,
        next_hop_resolver: Optional[Callable[[int, int], Optional[int]]] = None,
        trusted_ed25519_pubs: Optional[Dict[int, bytes]] = None,
        wire_tx_hook: Optional[Callable[[int, int, bytes, Callable[[bytes], None]], None]] = None,
        delivered_callback: Optional[Callable[[int, int, int, bytes, int], None]] = None,
        authority_ed25519_pubs: Optional[Dict[int, bytes]] = None,
        retain_grace_epochs: int = 1,
        rekey_callback: Optional[Callable[[EpochRekeyNotice], None]] = None,
    ) -> None:
        self.node_id = node_id
        self.identity = identity
        self.defense = defense
        self.transport_mode = transport_mode
        self.arq_enabled = arq_enabled
        self.max_retries = max_retries
        self.ack_timeout_s = ack_timeout_s
        self.next_hop_resolver = next_hop_resolver
        self.trusted_ed25519_pubs: Dict[int, bytes] = dict(trusted_ed25519_pubs or {})
        self.authority_ed25519_pubs: Dict[int, bytes] = dict(
            authority_ed25519_pubs if authority_ed25519_pubs is not None else self.trusted_ed25519_pubs
        )
        self.retain_grace_epochs = max(0, retain_grace_epochs)
        self.rekey_callback = rekey_callback
        self.wire_tx_hook = wire_tx_hook
        self.delivered_callback = delivered_callback

        if self.defense.revocation_list is None:
            self.defense.revocation_list = NodeRevocationList(self.authority_ed25519_pubs)

        self._lock = threading.RLock()
        self.peer_endpoints: Dict[int, Any] = {}
        self._pending_acks: Dict[Tuple[int, int, int], threading.Event] = {}
        self._tx_queue: queue.Queue[Optional[Tuple[int, int, int, bytes]]] = queue.Queue()
        self._stop_event = threading.Event()
        self.current_epoch: int = 1

        # Daemon counters
        self.hop_arq_retries: int = 0
        self.ack_timeouts: int = 0
        self.spoofed_acks_rejected: int = 0
        self.quarantine_notices_verified: int = 0
        self.quarantine_notices_forged_rejected: int = 0
        self.rekey_notices_verified: int = 0
        self.rekey_notices_forged_rejected: int = 0
        self.revocation_notices_verified: int = 0
        self.revocation_notices_forged_rejected: int = 0

        # Bind strictly isolated socket endpoint
        if transport_mode == TransportMode.AF_UNIX_DGRAM:
            if not unix_dir:
                raise ValueError("unix_dir is required for AF_UNIX_DGRAM mode")
            self.endpoint: Any = os.path.join(unix_dir, f"mesh_node_{node_id}.sock")
            if os.path.exists(self.endpoint):
                os.unlink(self.endpoint)
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self.sock.bind(self.endpoint)
        elif transport_mode == TransportMode.LOOPBACK_UDP:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind(("127.0.0.1", 0))
            host, port = self.sock.getsockname()
            if host != "127.0.0.1":
                self.sock.close()
                raise RuntimeError(f"Refusing non-loopback bind address {host}")
            self.endpoint = (host, port)
        else:
            raise ValueError(f"Unsupported TransportMode: {transport_mode}")

        for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, opt, 1024 * 1024)
            except OSError:
                pass
        self.sock.setblocking(False)

        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_r, False)
        os.set_blocking(self._wake_w, False)

        self._selector = selectors.DefaultSelector()
        self._selector.register(self.sock, selectors.EVENT_READ, data="sock")
        self._selector.register(self._wake_r, selectors.EVENT_READ, data="wake")

        self._rx_thread: Optional[threading.Thread] = None
        self._tx_thread: Optional[threading.Thread] = None

    def register_peer(self, peer_id: int, endpoint: Any, ed25519_pub: Optional[bytes] = None) -> None:
        self.peer_endpoints[peer_id] = endpoint
        if ed25519_pub is not None:
            self.trusted_ed25519_pubs[peer_id] = ed25519_pub

    def start(self) -> None:
        self._stop_event.clear()
        self._rx_thread = threading.Thread(
            target=self._rx_loop, name=f"mesh-rx-{self.node_id}", daemon=True
        )
        self._rx_thread.start()
        if self.arq_enabled:
            self._tx_thread = threading.Thread(
                target=self._tx_loop, name=f"mesh-tx-{self.node_id}", daemon=True
            )
            self._tx_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        try:
            os.write(self._wake_w, b"x")
        except OSError:
            pass
        if self._tx_thread is not None:
            self._tx_queue.put(None)
            self._tx_thread.join(timeout=2.0)
            self._tx_thread = None
        if self._rx_thread is not None:
            self._rx_thread.join(timeout=2.0)
            self._rx_thread = None
        self._selector.close()
        self.sock.close()
        for fd in (self._wake_r, self._wake_w):
            try:
                os.close(fd)
            except OSError:
                pass
        if self.transport_mode == TransportMode.AF_UNIX_DGRAM and isinstance(self.endpoint, str):
            if os.path.exists(self.endpoint):
                try:
                    os.unlink(self.endpoint)
                except OSError:
                    pass

    def _raw_sendto(self, peer_id: int, payload: bytes) -> None:
        endpoint = self.peer_endpoints.get(peer_id)
        if endpoint is None:
            return
        try:
            self.sock.sendto(payload, endpoint)
        except (BlockingIOError, OSError):
            pass

    def _dispatch_wire(self, peer_id: int, payload: bytes) -> None:
        if self.wire_tx_hook is not None:
            self.wire_tx_hook(
                self.node_id,
                peer_id,
                payload,
                lambda out_bytes: self._raw_sendto(peer_id, out_bytes),
            )
        else:
            self._raw_sendto(peer_id, payload)

    def send_with_arq(self, next_hop: int, epoch: int, seq_num: int, frame: bytes) -> bool:
        """Send a frame to next_hop, optionally awaiting authenticated HopAckFrame."""
        if not self.arq_enabled:
            self._dispatch_wire(next_hop, frame)
            return True

        key = (next_hop, epoch, seq_num)
        ev = threading.Event()
        with self._lock:
            self._pending_acks[key] = ev

        try:
            for attempt in range(self.max_retries + 1):
                if self._stop_event.is_set():
                    return False
                if attempt > 0:
                    with self._lock:
                        self.hop_arq_retries += 1
                self._dispatch_wire(next_hop, frame)
                if ev.wait(timeout=self.ack_timeout_s):
                    return True
            with self._lock:
                self.ack_timeouts += 1
            return False
        finally:
            with self._lock:
                self._pending_acks.pop(key, None)

    def _tx_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                item = self._tx_queue.get(timeout=0.05)
            except queue.Empty:
                continue
            if item is None:
                break
            next_hop, epoch, seq_num, frame = item
            self.send_with_arq(next_hop, epoch, seq_num, frame)

    def _broadcast_quarantine(self, suspect_id: int) -> None:
        notice_bytes = QuarantineNoticeCodec.sign_notice(self.identity, suspect_id)
        for peer_id in list(self.peer_endpoints.keys()):
            if peer_id != suspect_id:
                self._raw_sendto(peer_id, notice_bytes)

    def _send_hop_ack(self, prev_hop: int, epoch: int, seq_num: int) -> None:
        link_key = self.defense.link_keys.get(prev_hop)
        if link_key is None:
            return
        ack_bytes = HopAckCodec.build_ack(link_key, self.node_id, prev_hop, epoch, seq_num)
        self._dispatch_wire(prev_hop, ack_bytes)

    def _handle_datagram(self, raw: bytes) -> None:
        if len(raw) == HOP_ACK_STRUCT.size and raw[:4] == HOP_ACK_MAGIC:
            try:
                unpacked = HopAckFrame.unpack(raw)
            except ValueError:
                with self._lock:
                    self.spoofed_acks_rejected += 1
                return
            link_key = self.defense.link_keys.get(unpacked.ack_src)
            if link_key is None or HopAckCodec.verify_ack(link_key, raw) is None:
                with self._lock:
                    self.spoofed_acks_rejected += 1
                return
            with self._lock:
                ev = self._pending_acks.get((unpacked.ack_src, unpacked.epoch, unpacked.seq_num))
            if ev is not None:
                ev.set()
            return

        if len(raw) == QUARANTINE_NOTICE_STRUCT.size and raw[:4] == QUARANTINE_NOTICE_MAGIC:
            notice = QuarantineNoticeCodec.verify_notice(raw, self.trusted_ed25519_pubs)
            with self._lock:
                if notice is None:
                    self.quarantine_notices_forged_rejected += 1
                    return
                self.quarantine_notices_verified += 1
                self.defense.trust.quarantined.add(notice.suspect_id)
            return

        if len(raw) == NODE_REVOCATION_STRUCT.size and raw[:4] == NODE_REVOCATION_MAGIC:
            rev_list = self.defense.revocation_list
            with self._lock:
                rev_notice = (
                    rev_list.verify_and_apply_raw(raw) if rev_list is not None else None
                )
                if rev_notice is None:
                    self.revocation_notices_forged_rejected += 1
                    self.defense.telemetry.revocation_notices_forged_rejected += 1
                    return
                self.revocation_notices_verified += 1
                self.defense.telemetry.revocation_notices_verified += 1
                self.defense.evict_revoked_node(rev_notice.revoked_node_id)
            return

        if len(raw) == EPOCH_REKEY_STRUCT.size and raw[:4] == EPOCH_REKEY_MAGIC:
            rekey_notice = EpochRekeyCodec.verify_rekey(raw, self.authority_ed25519_pubs)
            with self._lock:
                if rekey_notice is None or rekey_notice.new_epoch <= self.current_epoch:
                    self.rekey_notices_forged_rejected += 1
                    self.defense.telemetry.rekey_notices_forged_rejected += 1
                    return
                self.current_epoch = rekey_notice.new_epoch
                self.rekey_notices_verified += 1
                self.defense.telemetry.rekey_notices_verified += 1
                self.defense.telemetry.epoch_rotations += 1
                min_keep = max(1, rekey_notice.new_epoch - self.retain_grace_epochs)
                self.defense.purge_epochs_below(min_keep)
            if self.rekey_callback is not None:
                self.rekey_callback(rekey_notice)
            return

        try:
            e2e_hdr, hop_hdr = DualLayerMeshCodec.parse_headers(raw)
        except ValueError:
            with self._lock:
                self.defense.telemetry.frames_rx += 1
                self.defense.telemetry.record_drop(DropReason.MALFORMED_FRAME)
            return

        resolver = None
        if self.next_hop_resolver is not None:
            resolver = lambda dst_id: self.next_hop_resolver(self.node_id, dst_id)

        with self._lock:
            decision = self.defense.process_frame(raw, next_hop_resolver=resolver)
            newly_quarantined = decision.quarantined_neighbor

        if newly_quarantined is not None:
            self._broadcast_quarantine(newly_quarantined)

        if self.arq_enabled and decision.hop_mac_verified and (
            decision.accepted or decision.reason == DropReason.DUPLICATE_SEQ_LOOP
        ):
            self._send_hop_ack(hop_hdr.prev_hop, e2e_hdr.epoch, e2e_hdr.seq_num)

        if not decision.accepted:
            return

        if decision.reason == DropReason.ACCEPTED and decision.plaintext is not None:
            if self.delivered_callback is not None:
                self.delivered_callback(
                    self.node_id,
                    e2e_hdr.src_id,
                    e2e_hdr.seq_num,
                    decision.plaintext,
                    time.monotonic_ns(),
                )
            return

        if decision.reason == DropReason.FORWARDED and decision.wire_frame is not None:
            _, out_hop = DualLayerMeshCodec.parse_headers(decision.wire_frame)
            if self.arq_enabled:
                self._tx_queue.put((out_hop.next_hop, e2e_hdr.epoch, e2e_hdr.seq_num, decision.wire_frame))
            else:
                self._dispatch_wire(out_hop.next_hop, decision.wire_frame)

    def _rx_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                events = self._selector.select(timeout=0.05)
            except OSError:
                break
            for key, _ in events:
                if key.data == "wake":
                    try:
                        os.read(self._wake_r, 1024)
                    except OSError:
                        pass
                    continue
                while not self._stop_event.is_set():
                    try:
                        data = self.sock.recv(65535)
                    except BlockingIOError:
                        break
                    except OSError:
                        return
                    self._handle_datagram(data)


class MeshDaemonCluster:
    """
    Orchestrates N isolated MeshDaemonNodes connected via AF_UNIX SOCK_DGRAM or
    127.0.0.1 loopback UDP with dynamic self-healing BFS shortest-path routing.
    """

    def __init__(
        self,
        num_nodes: int = 8,
        edges: Optional[Iterable[Tuple[int, int]]] = None,
        transport_mode: TransportMode = TransportMode.AF_UNIX_DGRAM,
        arq_enabled: bool = False,
        max_retries: int = 2,
        ack_timeout_s: float = 0.015,
        quarantine_threshold: int = 3,
        wire_tx_hook: Optional[Callable[[int, int, bytes, Callable[[bytes], None]], None]] = None,
        retain_grace_epochs: int = 1,
    ) -> None:
        self.transport_mode = transport_mode
        self.arq_enabled = arq_enabled
        self.retain_grace_epochs = max(0, retain_grace_epochs)
        self._unix_dir: Optional[str] = (
            tempfile.mkdtemp(prefix="mesh_guard_")
            if transport_mode == TransportMode.AF_UNIX_DGRAM
            else None
        )
        self._root_secret = os.urandom(32)
        self.epoch_schedule = KeyEvolvingEpochSchedule(
            initial_root_secret=self._root_secret,
            initial_epoch=1,
            retain_grace_epochs=self.retain_grace_epochs,
        )
        self.adjacency: Dict[int, Set[int]] = {nid: set() for nid in range(1, num_nodes + 1)}
        self.identities: Dict[int, MeshIdentityManager] = {}
        self.daemons: Dict[int, MeshDaemonNode] = {}

        self._delivery_lock = threading.Lock()
        self._delivery_events: Dict[Tuple[int, int, int], threading.Event] = {}
        self._delivery_times_ns: Dict[Tuple[int, int, int], int] = {}
        self._delivered_payloads: Dict[Tuple[int, int, int], bytes] = {}

        for nid in range(1, num_nodes + 1):
            self.identities[nid] = MeshIdentityManager(nid)

        trusted_pubs = {nid: ident.ed25519_public_bytes for nid, ident in self.identities.items()}
        self.coordinator_id: int = 1
        self.revocation_list = NodeRevocationList(trusted_pubs)
        self.rekey_distributor = GroupRekeyDistributor(
            coordinator_identity=self.identities[self.coordinator_id],
            revocation_list=self.revocation_list,
            member_x25519_pubs={
                nid: ident.x25519_public_bytes for nid, ident in self.identities.items()
            },
        )
        for nid in range(1, num_nodes + 1):
            defense = MeshDefenseNode(
                nid,
                quarantine_threshold=quarantine_threshold,
                revocation_list=NodeRevocationList(trusted_pubs),
            )
            self.daemons[nid] = MeshDaemonNode(
                node_id=nid,
                identity=self.identities[nid],
                defense=defense,
                transport_mode=transport_mode,
                unix_dir=self._unix_dir,
                arq_enabled=arq_enabled,
                max_retries=max_retries,
                ack_timeout_s=ack_timeout_s,
                next_hop_resolver=self._resolve_next_hop,
                trusted_ed25519_pubs=trusted_pubs,
                wire_tx_hook=wire_tx_hook,
                delivered_callback=self._on_delivered,
                authority_ed25519_pubs=trusted_pubs,
                retain_grace_epochs=self.retain_grace_epochs,
            )

        if edges is None:
            edges = [
                (1, 2), (2, 3), (3, 4), (4, 8),
                (1, 5), (5, 6), (6, 7), (7, 8),
                (2, 5), (3, 6), (4, 7),
            ]
        for u, v in edges:
            self.add_link(u, v)

        # Register peer endpoints so authenticated quarantine notices can propagate
        for u, d_u in self.daemons.items():
            for v, d_v in self.daemons.items():
                if u != v:
                    d_u.register_peer(v, d_v.endpoint, self.identities[v].ed25519_public_bytes)

    def add_link(self, u: int, v: int) -> None:
        self.adjacency[u].add(v)
        self.adjacency[v].add(u)
        key_uv = self.identities[u].derive_pairwise_link_key(
            v, self.identities[v].x25519_public_bytes
        )
        self.daemons[u].defense.install_link_key(v, key_uv)
        self.daemons[v].defense.install_link_key(u, key_uv)

    def setup_e2e_session(
        self, src_id: int, dst_id: int, epoch: int, cipher_id: Any
    ) -> E2ESessionMaterial:
        if epoch == 1 and 1 in self.epoch_schedule._epoch_secrets:
            mat = MeshIdentityManager.derive_e2e_material(
                self._root_secret, src_id, dst_id, epoch, cipher_id
            )
        else:
            mat = self.epoch_schedule.derive_e2e_material(src_id, dst_id, epoch, cipher_id)
        self.daemons[dst_id].defense.install_e2e_material(mat)
        return mat

    def broadcast_control_frame(self, raw_control: bytes, exclude_ids: Optional[Set[int]] = None) -> None:
        """Broadcast a signed control frame over isolated daemon sockets to active peers."""
        coord_daemon = self.daemons[self.coordinator_id]
        excluded = set(exclude_ids or ())
        for nid, daemon in self.daemons.items():
            if nid in excluded:
                continue
            if nid == self.coordinator_id:
                daemon._handle_datagram(raw_control)
            else:
                coord_daemon._raw_sendto(nid, raw_control)

    def revoke_node(
        self, revoked_node_id: int, effective_epoch: int, crl_seq: int, reason_code: int = 1
    ) -> bytes:
        """Issue and broadcast an Ed25519-signed NodeRevocationNotice across the daemon cluster."""
        coord_ident = self.identities[self.coordinator_id]
        notice_bytes = NodeRevocationCodec.sign_revocation(
            issuer_identity=coord_ident,
            revoked_node_id=revoked_node_id,
            effective_epoch=effective_epoch,
            crl_seq=crl_seq,
            reason_code=reason_code,
        )
        self.revocation_list.verify_and_apply_raw(notice_bytes)
        self.broadcast_control_frame(notice_bytes, exclude_ids={revoked_node_id})
        return notice_bytes

    def rotate_epoch_pcs(
        self,
        src_id: int,
        dst_id: int,
        cipher_id: MeshCipherId,
    ) -> Tuple[int, E2ESessionMaterial]:
        """
        Execute an X25519 group/pairwise epoch rotation across non-revoked members,
        broadcast a signed EpochRekeyNotice over daemon sockets, and return new E2E material.
        """
        new_epoch = self.epoch_schedule.current_epoch + 1
        notice_bytes, group_secret, envelopes = self.rekey_distributor.issue_group_rekey(
            new_epoch=new_epoch
        )
        # Verify destination unwraps its X25519 envelope (revoked nodes have no envelope)
        if dst_id not in envelopes:
            raise PermissionError(f"Destination node {dst_id} is revoked and excluded from epoch {new_epoch}")
        unwrapped_secret = GroupRekeyDistributor.unwrap_envelope(
            envelopes[dst_id],
            coordinator_id=self.coordinator_id,
            member_x25519_sk=self.identities[dst_id].x25519_private_key,
        )
        self.epoch_schedule.install_external_epoch_secret(new_epoch, unwrapped_secret)
        mat = self.epoch_schedule.derive_e2e_material(src_id, dst_id, new_epoch, cipher_id)
        self.daemons[dst_id].defense.install_e2e_material(mat)
        self.broadcast_control_frame(
            notice_bytes, exclude_ids=self.revocation_list.revoked_ids
        )
        return new_epoch, mat

    def wait_control_sync(
        self,
        expected_epoch: Optional[int] = None,
        expected_revoked_id: Optional[int] = None,
        timeout_s: float = 0.5,
    ) -> bool:
        """Wait until all active non-revoked daemons apply the latest epoch/revocation state."""
        deadline = time.monotonic() + timeout_s
        revoked = self.revocation_list.revoked_ids
        while time.monotonic() < deadline:
            ready = True
            for nid, daemon in self.daemons.items():
                if nid in revoked:
                    continue
                with daemon._lock:
                    if expected_epoch is not None and daemon.current_epoch < expected_epoch:
                        ready = False
                        break
                    if expected_revoked_id is not None and (
                        daemon.defense.revocation_list is None
                        or not daemon.defense.revocation_list.is_revoked(expected_revoked_id)
                    ):
                        ready = False
                        break
            if ready:
                return True
            time.sleep(0.001)
        return False

    def _resolve_next_hop(self, current_id: int, dst_id: int) -> Optional[int]:
        if current_id == dst_id:
            return None
        daemon = self.daemons[current_id]
        blocked = set(daemon.defense.trust.quarantined)
        if daemon.defense.revocation_list is not None:
            blocked.update(daemon.defense.revocation_list.revoked_ids)
        queue_bfs = deque([[current_id]])
        visited = {current_id}
        while queue_bfs:
            path = queue_bfs.popleft()
            curr = path[-1]
            if curr == dst_id:
                return path[1] if len(path) >= 2 else None
            for nxt in sorted(self.adjacency.get(curr, ())):
                if nxt not in visited and nxt not in blocked:
                    visited.add(nxt)
                    queue_bfs.append(path + [nxt])
        return None

    def _on_delivered(
        self, dst_id: int, src_id: int, seq_num: int, plaintext: bytes, rx_ns: int
    ) -> None:
        key = (src_id, dst_id, seq_num)
        with self._delivery_lock:
            self._delivery_times_ns[key] = rx_ns
            self._delivered_payloads[key] = plaintext
            ev = self._delivery_events.get(key)
        if ev is not None:
            ev.set()

    def start(self) -> None:
        for daemon in self.daemons.values():
            daemon.start()

    def stop(self) -> None:
        for daemon in self.daemons.values():
            daemon.stop()
        if self._unix_dir and os.path.exists(self._unix_dir):
            shutil.rmtree(self._unix_dir, ignore_errors=True)

    def __enter__(self) -> MeshDaemonCluster:
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    def send_e2e(
        self,
        e2e_mat: E2ESessionMaterial,
        seq_num: int,
        plaintext: bytes,
        ttl: int = 12,
        timeout_s: float = 0.5,
    ) -> Tuple[bool, float]:
        """Transmit one encrypted frame across the daemon cluster and await E2E delivery."""
        first_hop = self._resolve_next_hop(e2e_mat.src_id, e2e_mat.dst_id)
        if first_hop is None:
            return False, 0.0

        src_daemon = self.daemons[e2e_mat.src_id]
        link_key = src_daemon.defense.link_keys[first_hop]
        frame = DualLayerMeshCodec.seal_frame(
            e2e_material=e2e_mat,
            seq_num=seq_num,
            prev_hop=e2e_mat.src_id,
            next_hop=first_hop,
            hop_count=1,
            ttl=ttl,
            plaintext=plaintext,
            link_key=link_key,
        )

        key = (e2e_mat.src_id, e2e_mat.dst_id, seq_num)
        ev = threading.Event()
        with self._delivery_lock:
            self._delivery_events[key] = ev

        t0_ns = time.monotonic_ns()
        src_daemon.send_with_arq(first_hop, e2e_mat.epoch, seq_num, frame)
        delivered = ev.wait(timeout=timeout_s)
        with self._delivery_lock:
            rx_ns = self._delivery_times_ns.get(key, time.monotonic_ns())
            self._delivery_events.pop(key, None)

        latency_us = max(0.0, (rx_ns - t0_ns) / 1000.0)
        return delivered, latency_us

    def aggregate_counters(self) -> Dict[str, Any]:
        """Collect cluster-wide daemon telemetry."""
        retries = sum(d.hop_arq_retries for d in self.daemons.values())
        timeouts = sum(d.ack_timeouts for d in self.daemons.values())
        spoofed_acks = sum(d.spoofed_acks_rejected for d in self.daemons.values())
        q_verified = sum(d.quarantine_notices_verified for d in self.daemons.values())
        q_forged = sum(d.quarantine_notices_forged_rejected for d in self.daemons.values())
        replays = sum(d.defense.telemetry.dropped_pre_aead_loop for d in self.daemons.values())
        e2e_inv = sum(d.defense.telemetry.e2e_aead_invocations for d in self.daemons.values())
        rekey_verified = sum(d.rekey_notices_verified for d in self.daemons.values())
        rekey_forged = sum(d.rekey_notices_forged_rejected for d in self.daemons.values())
        rev_verified = sum(d.revocation_notices_verified for d in self.daemons.values())
        rev_forged = sum(d.revocation_notices_forged_rejected for d in self.daemons.values())
        revoked_drops = sum(d.defense.telemetry.dropped_revoked_node for d in self.daemons.values())
        stale_epoch_drops = sum(d.defense.telemetry.dropped_stale_epoch for d in self.daemons.values())
        quarantined: Set[int] = set()
        for d in self.daemons.values():
            quarantined.update(d.defense.trust.quarantined)
        return {
            "hop_arq_retries": retries,
            "ack_timeouts": timeouts,
            "spoofed_acks_rejected": spoofed_acks,
            "quarantine_notices_verified": q_verified,
            "quarantine_notices_forged_rejected": q_forged,
            "rekey_notices_verified": rekey_verified,
            "rekey_notices_forged_rejected": rekey_forged,
            "revocation_notices_verified": rev_verified,
            "revocation_notices_forged_rejected": rev_forged,
            "revoked_frames_blocked": revoked_drops,
            "stale_epoch_frames_blocked": stale_epoch_drops,
            "pre_aead_replays_blocked": replays,
            "e2e_aead_invocations": e2e_inv,
            "quarantined_relays": tuple(sorted(quarantined)),
        }
