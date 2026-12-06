"""
Red Engine: Adversarial IoT Mesh Topology Simulator & Attack Vector Generator.

Synthesizes strictly isolated virtual mesh graphs and offensive vectors:
  1. Hop-count / Sinkhole rank tampering & TTL-reset forwarding loops
  2. Rogue-relay E2E payload/AAD mutation (even with valid Hop-Link MAC)
  3. Multi-hop replay & broadcast storm floods
  4. Sybil Ed25519 join floods (invalid cookies, unknown identities, forged signatures)
  5. Isolated AF_UNIX SOCK_DGRAM multi-hop wire forwarding
"""

from __future__ import annotations

import os
import random
import socket
import struct
from collections import deque
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from mesh_iot_cryptoguard.blue_engine.mesh_crypto import (
    DualLayerMeshCodec,
    E2ESessionMaterial,
    MeshIdentityManager,
)
from mesh_iot_cryptoguard.blue_engine.mesh_guard import MeshDefenseNode, SybilJoinLimiter
from mesh_iot_cryptoguard.models import (
    E2E_HEADER_STRUCT,
    HOP_HEADER_STRUCT,
    HOP_MAC_LEN,
    DropReason,
    JoinRequest,
    MeshCipherId,
    MeshForwardDecision,
)


class MeshTopologySimulator:
    """Builds and routes traffic across a virtual multi-hop IoT mesh graph."""

    def __init__(
        self,
        num_nodes: int = 8,
        edges: Optional[Iterable[Tuple[int, int]]] = None,
        cipher_id: MeshCipherId = MeshCipherId.CHACHA20_POLY1305,
        quarantine_threshold: int = 3,
    ) -> None:
        self.cipher_id = cipher_id
        self.identities: Dict[int, MeshIdentityManager] = {}
        self.nodes: Dict[int, MeshDefenseNode] = {}
        self.adjacency: Dict[int, Set[int]] = {}
        self._root_secret = os.urandom(32)

        for nid in range(1, num_nodes + 1):
            self.identities[nid] = MeshIdentityManager(nid)
            self.nodes[nid] = MeshDefenseNode(nid, quarantine_threshold=quarantine_threshold)
            self.adjacency[nid] = set()

        if edges is None:
            # Default 8-node multi-path mesh with redundant relay paths between 1 and 8
            edges = [
                (1, 2), (2, 3), (3, 4), (4, 8),  # Primary path (4 hops)
                (1, 5), (5, 6), (6, 7), (7, 8),  # Alternate backup path (4 hops)
                (2, 5), (3, 6), (4, 7),          # Cross-links
            ]

        for u, v in edges:
            self.add_link(u, v)

    def add_link(self, u: int, v: int) -> None:
        self.adjacency[u].add(v)
        self.adjacency[v].add(u)
        key_uv = self.identities[u].derive_pairwise_link_key(
            v, self.identities[v].x25519_public_bytes
        )
        key_vu = self.identities[v].derive_pairwise_link_key(
            u, self.identities[u].x25519_public_bytes
        )
        assert key_uv == key_vu
        self.nodes[u].install_link_key(v, key_uv)
        self.nodes[v].install_link_key(u, key_vu)

    def setup_e2e_session(self, src_id: int, dst_id: int, epoch: int = 1) -> E2ESessionMaterial:
        mat = MeshIdentityManager.derive_e2e_material(
            self._root_secret, src_id, dst_id, epoch, self.cipher_id
        )
        self.nodes[dst_id].install_e2e_material(mat)
        return mat

    def shortest_path(
        self, src_id: int, dst_id: int, excluded_nodes: Optional[Set[int]] = None
    ) -> Optional[List[int]]:
        """Compute shortest active hop path avoiding quarantined or excluded relays."""
        blocked = set(excluded_nodes or ())
        for nid, node in self.nodes.items():
            blocked.update(node.trust.quarantined)
        if src_id in blocked or dst_id in blocked:
            return None

        queue = deque([[src_id]])
        visited = {src_id}
        while queue:
            path = queue.popleft()
            curr = path[-1]
            if curr == dst_id:
                return path
            for nxt in sorted(self.adjacency.get(curr, ())):
                if nxt not in visited and nxt not in blocked:
                    visited.add(nxt)
                    queue.append(path + [nxt])
        return None

    def send_multihop(
        self,
        e2e_mat: E2ESessionMaterial,
        seq_num: int,
        plaintext: bytes,
        ttl: int = 12,
        relay_hook: Optional[Callable[[int, bytes], bytes]] = None,
        excluded_nodes: Optional[Set[int]] = None,
    ) -> Tuple[MeshForwardDecision, List[int]]:
        """Seal frame at src_id and forward hop-by-hop across MeshDefenseNodes."""
        path = self.shortest_path(e2e_mat.src_id, e2e_mat.dst_id, excluded_nodes=excluded_nodes)
        if not path or len(path) < 2:
            return MeshForwardDecision(accepted=False, reason=DropReason.UNTRUSTED_RELAY), []

        first_hop = path[1]
        src_node = self.nodes[e2e_mat.src_id]
        frame = DualLayerMeshCodec.seal_frame(
            e2e_material=e2e_mat,
            seq_num=seq_num,
            prev_hop=e2e_mat.src_id,
            next_hop=first_hop,
            hop_count=1,
            ttl=ttl,
            plaintext=plaintext,
            link_key=src_node.link_keys[first_hop],
        )

        for idx in range(1, len(path)):
            curr_id = path[idx]
            curr_node = self.nodes[curr_id]
            if idx == len(path) - 1:
                decision = curr_node.process_frame(frame)
                return decision, path

            next_id = path[idx + 1]
            decision = curr_node.process_frame(
                frame, next_hop_resolver=lambda _dst, nid=next_id: nid
            )
            if not decision.accepted or decision.wire_frame is None:
                return decision, path[: idx + 1]
            frame = decision.wire_frame
            if relay_hook is not None:
                frame = relay_hook(curr_id, frame)

        return MeshForwardDecision(accepted=False, reason=DropReason.MALFORMED_FRAME), path

    def send_over_unix_dgram_chain(
        self,
        e2e_mat: E2ESessionMaterial,
        seq_num: int,
        plaintext: bytes,
        ttl: int = 12,
    ) -> MeshForwardDecision:
        """Exercise real kernel AF_UNIX SOCK_DGRAM IPC across every hop on the shortest path."""
        path = self.shortest_path(e2e_mat.src_id, e2e_mat.dst_id)
        if not path or len(path) < 2:
            return MeshForwardDecision(accepted=False, reason=DropReason.UNTRUSTED_RELAY)

        src_node = self.nodes[e2e_mat.src_id]
        wire = DualLayerMeshCodec.seal_frame(
            e2e_material=e2e_mat,
            seq_num=seq_num,
            prev_hop=e2e_mat.src_id,
            next_hop=path[1],
            hop_count=1,
            ttl=ttl,
            plaintext=plaintext,
            link_key=src_node.link_keys[path[1]],
        )

        for idx in range(1, len(path)):
            s_tx, s_rx = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                s_tx.sendall(wire)
                rx_frame = s_rx.recv(65535)
            finally:
                s_tx.close()
                s_rx.close()

            curr_node = self.nodes[path[idx]]
            if idx == len(path) - 1:
                return curr_node.process_frame(rx_frame)
            next_id = path[idx + 1]
            dec = curr_node.process_frame(
                rx_frame, next_hop_resolver=lambda _dst, nid=next_id: nid
            )
            if not dec.accepted or dec.wire_frame is None:
                return dec
            wire = dec.wire_frame
        return MeshForwardDecision(accepted=False, reason=DropReason.MALFORMED_FRAME)


class MeshAdversaryEngine:
    """Generates reproducible offensive mesh vectors for Red/Blue evaluation."""

    @staticmethod
    def mutate_hop_spoof(
        frame: bytes, forged_hop_count: int = 0, forged_ttl: int = 255
    ) -> bytes:
        """Tamper with mutable HopHeader fields without knowing the pairwise link key."""
        e2e_bytes = frame[: E2E_HEADER_STRUCT.size]
        hop_offset = E2E_HEADER_STRUCT.size
        prev_hop, next_hop, _, _ = HOP_HEADER_STRUCT.unpack_from(frame, hop_offset)
        forged_hop = HOP_HEADER_STRUCT.pack(prev_hop, next_hop, forged_hop_count, forged_ttl)
        rest = frame[hop_offset + HOP_HEADER_STRUCT.size :]
        return e2e_bytes + forged_hop + rest

    @staticmethod
    def mutate_payload_with_valid_hop_mac(
        frame: bytes, link_key: bytes, bit_offset_from_payload: int = 0
    ) -> bytes:
        """
        Simulate a compromised relay possessing a valid Hop-Link key that flips
        ciphertext bits in transit and re-signs the Hop-Link MAC.
        """
        payload_start = E2E_HEADER_STRUCT.size + HOP_HEADER_STRUCT.size
        body = bytearray(frame[:-HOP_MAC_LEN])
        target_idx = min(len(body) - 1, payload_start + bit_offset_from_payload)
        body[target_idx] ^= 0x01
        new_mac = DualLayerMeshCodec.compute_hop_mac(link_key, bytes(body))
        return bytes(body) + new_mac

    @staticmethod
    def build_replay_storm(
        legit_frames: List[bytes], replay_ratio: float = 0.80, seed: int = 42
    ) -> Tuple[List[Tuple[bytes, bool]], int, int]:
        """Mix legitimate frames with duplicated multi-hop replay floods."""
        rng = random.Random(seed)
        total = int(round(len(legit_frames) / max(1e-6, 1.0 - replay_ratio)))
        replay_count = max(0, total - len(legit_frames))
        stream: List[Tuple[bytes, bool]] = [(f, False) for f in legit_frames]
        for _ in range(replay_count):
            stream.append((rng.choice(legit_frames), True))
        # Preserve original valid frame first, shuffle only replays into stream
        legit_iter = iter(legit_frames)
        replays = [f for f, is_rep in stream if is_rep]
        mixed: List[Tuple[bytes, bool]] = []
        replay_idx = 0
        for f in legit_frames:
            mixed.append((f, False))
            while replay_idx < len(replays) and rng.random() < replay_ratio:
                mixed.append((replays[replay_idx], True))
                replay_idx += 1
        while replay_idx < len(replays):
            mixed.append((replays[replay_idx], True))
            replay_idx += 1
        _ = legit_iter
        return mixed, len(legit_frames), len(replays)

    @staticmethod
    def build_sybil_join_flood(
        limiter: SybilJoinLimiter,
        valid_identities: Dict[int, MeshIdentityManager],
        total_requests: int = 1000,
        flood_ratio: float = 0.85,
        seed: int = 42,
    ) -> Tuple[List[Tuple[JoinRequest, bool]], int, int]:
        """Synthesize valid Ed25519+cookie joins mixed with forged Sybil flood requests."""
        rng = random.Random(seed)
        valid_ids = sorted(valid_identities.keys())
        n_valid = max(1, int(round(total_requests * (1.0 - flood_ratio))))
        n_sybil = max(0, total_requests - n_valid)

        items: List[Tuple[JoinRequest, bool]] = []
        for i in range(n_valid):
            nid = valid_ids[i % len(valid_ids)]
            ident = valid_identities[nid]
            nonce = struct.pack("!Q", i + 1) + os.urandom(8)
            cookie = limiter.issue_cookie(nid, ident.ed25519_public_bytes, nonce)
            sig = ident.sign_identity(struct.pack("!I", nid) + nonce + cookie)
            items.append(
                (
                    JoinRequest(
                        node_id=nid,
                        ed25519_pub=ident.ed25519_public_bytes,
                        nonce=nonce,
                        cookie=cookie,
                        signature=sig,
                    ),
                    False,
                )
            )

        for j in range(n_sybil):
            spoof_id = 50_000 + (j % 250)
            nonce = struct.pack("!Q", 100_000 + j) + os.urandom(8)
            items.append(
                (
                    JoinRequest(
                        node_id=spoof_id,
                        ed25519_pub=os.urandom(32),
                        nonce=nonce,
                        cookie=os.urandom(16),
                        signature=os.urandom(64),
                    ),
                    True,
                )
            )

        rng.shuffle(items)
        return items, n_valid, n_sybil
