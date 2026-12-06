# Dual-Layer Authenticated Routing, Sybil Admission Control, and Self-Healing Defense for Encrypted IoT Mesh Networks

**Author**: RMNO21 (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on IoT & Wireless Network Security

---

## Abstract
Low-power and lossy IoT mesh networks rely on intermediate nodes to forward datagrams across multiple wireless hops. Single-layer link encryption exposes end-to-end payloads to compromised relays, while pure end-to-end encryption leaves hop-count and time-to-live (TTL) fields unauthenticated, enabling sinkhole rank downgrades, forwarding loops, multi-hop replay storms, and Ed25519 Sybil join floods. We present **Mesh-IoT-CryptoGuard**, a dual-layer cryptographic mesh transport and self-healing defense architecture pairing end-to-end Authenticated Encryption with Associated Data (AEAD: `AES-128-CCM`, `AES-256-GCM`, `ChaCha20-Poly1305`) with per-hop X25519-derived `HMAC-SHA256` link tags, an $O(1)$ pre-AEAD loop deduplication cache, stateless HMAC cookie Sybil admission filtering, and autonomous relay quarantine with shortest-path rerouting. Evaluated on a Linux `7.0.0-44-generic` host using OpenSSL C bindings and isolated `AF_UNIX` `SOCK_DGRAM` multi-hop links, 1,024 B frames process in 7.44 $\mu$s (`AES-256-GCM` seal, 131.2 MiB/s), 7.97 $\mu$s (`ChaCha20-Poly1305`, 122.5 MiB/s), and 9.09 $\mu$s (`AES-128-CCM`, 107.4 MiB/s), with 4-hop `AF_UNIX` delivery sustaining 9,769--10,171 pkt/s. Under a 5,000-frame, 4-hop 80% replay storm, Hop-1 pre-AEAD deduplication cuts mesh CPU time by 67.0% to 67.9% while blocking 4,000/4,000 replays. Under an 85% Sybil join flood (2,000 requests), stateless cookie admission cuts OpenSSL Ed25519 verifications by 85.0% (2,000 to 300), and autonomous quarantine isolates a tampering relay within 3 frames to recover 99.4% (497/500) end-to-end delivery.

---

## 1. Introduction & Threat Model

In multi-hop IoT mesh protocols such as RPL (RFC 6550) and Thread/IEEE 802.15.4, datagrams traverse untrusted intermediate forwarders before reaching a border router or sink. Deploying only hop-by-hop link encryption allows any compromised relay to inspect or modify application payloads. Conversely, applying end-to-end AEAD alone leaves mutable routing fields (`hop_count`, `ttl`, `prev_hop`, `next_hop`) unprotected against rank spoofing and TTL-reset loops documented in RFC 7416.

We model an active mesh adversary $\mathcal{A}$ controlling external transmitters and up to $f$ compromised intermediate relays capable of:
1. **Hop-Count & TTL Tampering**: Resetting `hop_count = 0` (sinkhole rank spoofing) or inflating `ttl = 255` to sustain routing loops.
2. **Relay Payload Mutation**: Flipping ciphertext or immutable header bits in transit even while holding valid pairwise neighbor link keys.
3. **Multi-Hop Replay Storms**: Re-injecting captured valid frames across mesh links at 80% flood ratios to amplify relay forwarding and destination AEAD CPU load.
4. **Sybil Join Floods**: Injecting bursts of spoofed `node_id` join requests with invalid signatures to exhaust Ed25519 (RFC 8032) verification budgets and neighbor tables.

---

## 2. Dual-Layer Protocol & Self-Healing Architecture

### 2.1 Wire Framing & Cryptographic Separation
Each wire frame partitions immutable end-to-end metadata from mutable per-hop routing fields:
- **Immutable `E2EHeader` (22 B, `!HHIIHQ`)**: Encodes `version`, `cipher_id`, `src_id`, `dst_id`, `epoch`, and 64-bit `seq_num`. Passed verbatim as AEAD Associated Data (`AAD`) to `AES_128_CCM` (RFC 8152), `AES_256_GCM` (RFC 5116), or `CHACHA20_POLY1305` (RFC 8439), with deterministic XOR-IV nonces derived via HKDF-SHA256 (RFC 5869).
- **Mutable `HopHeader` (10 B, `!IIBB`)**: Encodes `prev_hop`, `next_hop`, `hop_count`, and `ttl`. Relays update only these 10 bytes (`hop_count + 1`, `ttl - 1`) without possessing end-to-end decryption keys.
- **Pairwise Hop-Link MAC (16 B)**: Truncated `HMAC-SHA256` computed over `E2EHeader || HopHeader || Ciphertext || E2E_Tag` using a 256-bit link key derived via X25519 (RFC 7748) and HKDF-SHA256 sorted by canonical neighbor IDs. Binding the Hop-Link MAC across both the mutable hop header and the E2E ciphertext prevents hop-header transplantation across frames.

### 2.2 Stateful Admission, Pre-Ed25519 Sybil Filtering & Quarantine
`MeshDefenseNode` enforces five sequential checks prior to forwarding or E2E AEAD decryption: (1) quarantined-neighbor rejection (`QUARANTINED_RELAY`), (2) TTL and `max_hops` bounds (`TTL_EXPIRED`, `HOP_LIMIT_EXCEEDED`), (3) Hop-Link MAC verification (`HOP_LINK_MAC_INVALID`), (4) $O(1)$ `OrderedDict` LRU deduplication keyed by `(src_id, epoch, seq_num)` dropping multi-hop replay storms (`DUPLICATE_SEQ_LOOP`) and hop-count regressions (`HOP_MONOTONICITY_VIOLATION`) at Hop 1, and (5) E2E AEAD authentication with post-verification dedup commitment.

For mesh admission, `SybilJoinLimiter` checks a stateless 16-byte `HMAC-SHA256` cookie and trusted identity registry *before* allocating per-node token buckets or invoking Ed25519 verification, preventing both CPU exhaustion and neighbor-table memory growth under random spoofed `node_id` floods. Whenever a relay accumulates `quarantine_threshold = 3` MAC, monotonicity, or E2E tag violations in `RelayTrustTracker`, the sink quarantines the node and BFS shortest-path routing (`MeshTopologySimulator.shortest_path`) detours around the faulty link.

---

## 3. Empirical Evaluation

All benchmarks ran on Linux `7.0.0-44-generic` (Python 3.14.4, OpenSSL C bindings via `cryptography`) across in-memory mesh graphs and isolated `AF_UNIX` `SOCK_DGRAM` channels. Host wireless interface `wlo1` remained untouched.

### 3.1 Dual-Layer Cipher & 4-Hop Transport Performance
| Cipher Suite | Payload | Seal ($\mu$s / MiB/s) | Relay Rewrap ($\mu$s / P99) | Open ($\mu$s / MiB/s) | 4-Hop `AF_UNIX` IPC (pkt/s) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `AES_128_CCM` | 64 B | 9.56 / 6.4 | 6.20 / 8.96 | 8.47 / 7.2 | -- |
| `AES_128_CCM` | 256 B | 7.35 / 33.2 | 5.07 / 7.18 | 7.08 / 34.5 | 102.37 $\mu$s (9,769.0) |
| `AES_128_CCM` | 1,024 B | 9.09 / 107.4 | 6.09 / 7.05 | 8.34 / 117.1 | -- |
| `AES_256_GCM` | 64 B | 6.33 / 9.6 | 4.76 / 5.38 | 6.07 / 10.1 | -- |
| `AES_256_GCM` | 256 B | 6.43 / 38.0 | 4.96 / 5.65 | 6.28 / 38.9 | 98.94 $\mu$s (10,107.0) |
| `AES_256_GCM` | 1,024 B | 7.44 / 131.2 | 5.99 / 6.80 | 7.07 / 138.2 | -- |
| `CHACHA20_POLY1305` | 64 B | 6.56 / 9.3 | 4.79 / 5.46 | 6.42 / 9.5 | -- |
| `CHACHA20_POLY1305` | 256 B | 6.88 / 35.5 | 4.96 / 5.68 | 6.73 / 36.3 | 98.32 $\mu$s (10,171.3) |
| `CHACHA20_POLY1305` | 1,024 B | 7.97 / 122.5 | 6.01 / 7.00 | 7.74 / 126.2 | -- |

Relay hop re-wrapping completes in 4.76--6.09 $\mu$s without invoking E2E decryption. End-to-end 4-hop `AF_UNIX` `SOCK_DGRAM` forwarding sustains 9,769.0 to 10,171.3 pkt/s at 256 B payloads.

### 3.2 Replay Storm, Sybil Join Flood & Self-Healing Recovery
- **80% 4-Hop Replay Storm (5,000 frames, 1,024 B)**: Without pre-AEAD deduplication, 4-hop forwarding executed 20,000 hop checks and 5,000 E2E AEAD decryptions in 237.96 ms (`AES_128_CCM`) and 231.42 ms (`CHACHA20_POLY1305`). Hop-1 `BoundedDedupCache` blocked **4,000/4,000 (100%)** replayed frames prior to forwarding, reducing E2E AEAD invocations to 1,000 and cutting total mesh CPU time by **67.9%** (76.34 ms) and **67.0%** (76.27 ms).
- **85% Sybil Join Flood (2,000 requests)**: Baseline Ed25519-first admission executed 2,000 signature checks in 45.42 ms. Stateless cookie filtering in `SybilJoinLimiter` blocked **1,700/1,700 (100%)** Sybil requests before Curve25519/Ed25519 verification, reducing Ed25519 invocations by **85.0%** (to 300), cutting wall time by 13.4% (39.33 ms) on x86_64 while preserving 300/300 valid joins.
- **Rogue-Relay Quarantine & Rerouting (500 packets)**: When compromised Relay 4 flipped E2E ciphertext bits while re-signing valid Hop-Link MACs, `RelayTrustTracker` quarantined Relay 4 at packet #3 and BFS rerouting recovered **497/500 (99.4%)** end-to-end packet delivery in 27.57 ms total wall time.

---

## 4. Conclusion
Decoupling immutable E2E AEAD headers from per-hop X25519-derived `HMAC-SHA256` routing MACs prevents intermediate payload exposure and hop-count/TTL tampering simultaneously. Combining Hop-1 $O(1)$ loop deduplication, stateless HMAC cookie Sybil filtering, and thresholded relay quarantine reduces multi-hop replay CPU load by 67.0%--67.9%, eliminates 85% of forged Ed25519 signature work, and restores 99.4% delivery after relay compromise.
