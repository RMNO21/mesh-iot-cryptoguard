# Mesh-IoT-CryptoGuard Protocol & Security Architecture

## Threat Model & Multi-Hop Constraints
Wireless IoT mesh networks (RPL per RFC 6550 / RFC 7416, IEEE 802.15.4 / Thread) depend on intermediate nodes to forward frames across multi-hop paths. Single-layer hop encryption exposes end-to-end payloads to compromised relays, whereas pure end-to-end encryption leaves routing headers unauthenticated so a malicious relay can reset `hop_count` (sinkhole rank downgrade), inflate `ttl` (forwarding loops), amplify broadcast replay storms, or exhaust coordinator CPU with spoofed Ed25519 Sybil join floods.

## Dual-Layer Wire Format (64 Bytes Overhead)
Each frame separates immutable end-to-end metadata from mutable per-hop routing fields:
```
+--------------------------+--------------------+-----------------------------+-------------------+
| E2EHeader (22 B, !HHIIHQ)| HopHeader (10 B)   | AEAD Ciphertext + 16 B Tag  | Hop-Link MAC (16B)|
+--------------------------+--------------------+-----------------------------+-------------------+
```
1. **Immutable `E2EHeader` (22 B)**: `version (2B) || cipher_id (2B) || src_id (4B) || dst_id (4B) || epoch (2B) || seq_num (8B)`. Passed directly as AEAD Associated Data (`AAD`) for `AES_128_CCM` (RFC 8152 COSE), `AES_256_GCM` (RFC 5116), or `CHACHA20_POLY1305` (RFC 8439).
2. **Mutable `HopHeader` (10 B)**: `prev_hop (4B) || next_hop (4B) || hop_count (1B) || ttl (1B)`. Relays update only this header (`prev_hop = self`, `hop_count += 1`, `ttl -= 1`) without touching the E2E header or ciphertext.
3. **Pairwise Hop-Link MAC (16 B)**: Truncated `HMAC-SHA256(link_key, e2e_hdr || hop_hdr || ct_and_tag)` keyed via X25519 (RFC 7748) + HKDF-SHA256 (RFC 5869) between adjacent neighbors.

## Stateful Defense-in-Depth Admission Pipeline (`MeshDefenseNode`)
Incoming frames pass through five ordered gates before E2E decryption or forwarding:
1. **Quarantine Short-Circuit**: Frames from neighbors marked by `RelayTrustTracker` fail immediately with `QUARANTINED_RELAY`.
2. **Hop & TTL Bounds**: Rejects `ttl == 0` (`TTL_EXPIRED`) and out-of-range `hop_count` (`HOP_LIMIT_EXCEEDED`).
3. **Hop-Link MAC Verification**: Rejects tampered routing headers or unauthenticated relays (`HOP_LINK_MAC_INVALID`, `UNTRUSTED_RELAY`) and increments neighbor violation counters.
4. **O(1) Pre-AEAD Loop & Replay Cache (`BoundedDedupCache`)**: Bounded `OrderedDict` LRU keyed by `(src_id, epoch, seq_num)` drops multi-hop replay storms (`DUPLICATE_SEQ_LOOP`) and hop-count regressions (`HOP_MONOTONICITY_VIOLATION`) at Hop 1 prior to forwarding or E2E decryption.
5. **Authenticated Forward or E2E Open**: Relays rewrap `HopHeader` and recompute the outgoing Hop-Link MAC; destinations verify the E2E AEAD tag before committing `(src_id, epoch, seq_num)` to `BoundedDedupCache` and quarantine relays on `InvalidTag`.

## Pre-Ed25519 Sybil Admission Control (`SybilJoinLimiter`)
Join requests pass stateless `HMAC-SHA256` cookie verification (`SYBIL_COOKIE_INVALID`) and trusted identity lookup (`UNTRUSTED_RELAY`) before allocating per-ID `TokenBucketLimiter` state or invoking OpenSSL Ed25519 (RFC 8032) verification.

## Isolated Multi-Hop Daemons, Authenticated ARQ & Quarantine Control Plane
`MeshDaemonNode` and `MeshDaemonCluster` execute independent `selectors.DefaultSelector` event loops strictly bound to private temporary `AF_UNIX` `SOCK_DGRAM` sockets or `127.0.0.1` loopback UDP sockets so host network interfaces remain isolated:
1. **38-Byte Authenticated Hop-Link ARQ (`HopAckFrame`)**: `magic ("MACK", 4B) || ack_src (4B) || ack_dst (4B) || epoch (2B) || seq_num (8B) || mac16 (16B)` authenticated via pairwise `HMAC-SHA256(link_key, ...)`. Because `38 < MIN_MESH_FRAME_LEN (64)`, data and control frames demultiplex unambiguously. When a returning ACK is lost over the wireless channel, retransmissions hit `DUPLICATE_SEQ_LOOP` with `hop_mac_verified == True`: the receiver suppresses redundant forwarding and E2E decryption while re-emitting the `HopAckFrame`, avoiding false-positive relay quarantines (`FP = 0`).
2. **84-Byte Ed25519-Signed Quarantine Propagation (`QuarantineNotice`)**: `magic ("MQNT", 4B) || reporter_id (4B) || suspect_id (4B) || timestamp_ns (8B) || ed25519_sig (64B)`. Nodes verify the reporter against `trusted_ed25519_pubs` prior to updating `RelayTrustTracker.quarantined`, preventing forged quarantine DoS frames from isolating honest relays.
3. **Non-Blocking RX/TX Split**: RX selector loops process frames, emit ACKs, and verify control messages without blocking; when `arq_enabled=True`, an asynchronous per-node TX worker manages bounded retry timers (`max_retries`, `ack_timeout_s`) via `threading.Event` wakeups.

## Key-Evolving Mesh Epochs & Node Revocation Lists (`mesh_epochs.py`)
1. **RFC 7748 Torsion-Point Validation**: `validate_x25519_public_bytes` masks bit 255 and rejects all 14 canonical RFC 7748 Section 6.1 Curve25519 low-order points before ECDH, paired with constant-time all-zero shared-secret rejection (`x25519_dh_checked`).
2. **Forward Secrecy & X25519 PCS Ratchet (`KeyEvolvingEpochSchedule`)**: Advances epoch keys either via one-way HKDF-SHA256 chaining or X25519 ephemeral ECDH `HKDF-Extract`/`HKDF-Expand` ratcheting (`advance_pcs_epoch`), purging retired epoch secrets below `current_epoch - retain_grace_epochs` via `MeshDefenseNode.purge_epochs_below`. Stale-epoch frames fail pre-AEAD with `STALE_EPOCH_KEY`.
3. **Revocation-Aware Group Rekeying (`GroupRekeyDistributor`)**: Issues a 116-byte Ed25519-signed `EpochRekeyNotice` (`MRKY`: `!4sIHHQ32s64s`) and wraps per-member `EpochKeyEnvelope`s using `X25519 + HKDF-SHA256 + ChaCha20-Poly1305` strictly for active non-revoked nodes, guaranteeing post-revocation confidentiality.
4. **Monotonic Node Revocation List (`NodeRevocationList` & `NodeRevocationNotice`)**: 92-byte Ed25519-signed control frame (`MNRV`: `!4sIIHIHQ64s`) enforcing strictly increasing `crl_seq` against rollback attacks. Revoked peers are evicted from link/E2E tables, excluded from BFS routing, and dropped pre-AEAD across both forwarding (`REVOKED_NODE`) and `SybilJoinLimiter` admission.

## Formal Security Invariants & Thread Safety (`security_audit.py`)
`MeshDefenseNode` protects its deduplication LRU, `RelayTrustTracker`, and telemetry counters with a reentrant `threading.RLock`, ensuring race-free state transitions under concurrent multi-flow forwarding. `MeshSecurityProofAuditor` deterministically verifies eight core protocol invariants (`INV-1..INV-8`, 372 trials):
1. **INV-1 (E2E Non-Malleability)**: Bit mutations in `E2EHeader`, ciphertext, or AEAD tag fail authentication across `AES_128_CCM`, `AES_256_GCM`, and `CHACHA20_POLY1305` without committing `BoundedDedupCache`.
2. **INV-2 (Hop-Link MAC Binding)**: Mutating `HopHeader` fields or transplanting valid `(HopHeader, HopMAC)` pairs across frames fails pre-AEAD (`HOP_LINK_MAC_INVALID` / `UNTRUSTED_RELAY`).
3. **INV-3 (Pre-AEAD Loop & Sinkhole Guard)**: Replays (`DUPLICATE_SEQ_LOOP`) and hop-count regressions (`HOP_MONOTONICITY_VIOLATION`) drop before forwarding or E2E decryption, while invalid-MAC frames never poison the LRU cache.
4. **INV-4 (Pre-Ed25519 Sybil Isolation)**: Invalid HMAC cookies, revoked node IDs, and unregistered peers drop before allocating token-bucket state or calling Ed25519.
5. **INV-5 (ARQ vs. Quarantine Separation)**: Pairwise `HopAckFrame` MACs reject spoofed ACKs, Ed25519 `QuarantineNotice` checks reject forged isolations, and benign ACK-loss retries emit re-ACKs with zero false-positive violations.
6. **INV-6 (RFC 7748 Torsion & HKDF Domain Separation)**: All 14 canonical low-order Curve25519 points fail pre-ECDH, and E2E/link keys remain domain-separated across node pairs, epochs, and ciphers.
7. **INV-7 (Forward Secrecy & PCS Healing)**: Retired epoch secrets below `min_active_epoch` are purged from memory (`STALE_EPOCH_KEY`), and an ephemeral X25519 PCS ratchet heals chaining-key compromise.
8. **INV-8 (Monotonic NRL & Revocation Secrecy)**: Stale `crl_seq` rollbacks and untrusted issuers fail verification, revoked peers are omitted from `GroupRekeyDistributor` envelopes, and post-revocation frames drop pre-AEAD (`REVOKED_NODE`).
