# Dual-Layer Authenticated Routing, Sybil Admission Control, and Self-Healing Defense for Encrypted IoT Mesh Networks

**Author**: Raman Tondro (RMNO21) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on IoT & Wireless Network Security

---

## Abstract
Low-power and lossy IoT mesh networks rely on intermediate nodes to forward datagrams across multiple wireless hops. Single-layer link encryption exposes end-to-end payloads to compromised relays, while pure end-to-end encryption leaves hop-count and time-to-live (TTL) fields unauthenticated, enabling sinkhole rank downgrades, forwarding loops, multi-hop replay storms, and Ed25519 Sybil join floods. Static epoch secrets also fail to bound passive key-compromise exposure or exclude revoked devices from subsequent traffic. We present **Mesh-IoT-CryptoGuard**, a dual-layer cryptographic mesh transport and self-healing defense architecture pairing end-to-end Authenticated Encryption with Associated Data (AEAD: `AES-128-CCM`, `AES-256-GCM`, `ChaCha20-Poly1305`) with per-hop X25519-derived `HMAC-SHA256` link tags, an $O(1)$ pre-AEAD loop deduplication cache, stateless HMAC cookie Sybil filtering, authenticated Hop-Link Automatic Repeat Request (ARQ), Ed25519-signed relay quarantine propagation, and key-evolving X25519 mesh epochs with monotonic Node Revocation Lists (NRLs). Evaluated on a 16-core Intel Core Ultra 9 285H running Linux `7.0.0-44-generic` with OpenSSL C bindings and isolated `AF_UNIX` `SOCK_DGRAM` and `127.0.0.1` loopback UDP selector daemons, 20-trial sweeps at 1,024 B establish sealing latencies of 7.10 $\mu$s (`AES-256-GCM`, 95% CI [7.07, 7.12] $\mu$s, 137.6 MiB/s), 7.96 $\mu$s (`ChaCha20-Poly1305`, 122.7 MiB/s), and 8.40 $\mu$s (`AES-128-CCM`, 116.3 MiB/s). Under a 5,000-frame, 4-hop 80% replay storm, Hop-1 deduplication cuts mesh CPU time by 67.0% to 67.9% while blocking 4,000/4,000 replays, and stateless cookie admission eliminates 85.0% of Ed25519 verifications under an 85% Sybil join flood. Across Gilbert-Elliott burst fades and IEEE 802.15.4 CSMA/CA collisions, authenticated Hop-Link ARQ lifts 4-hop Packet Delivery Ratio (PDR) from 59.2% to 100.0% under moderate fade and from 34.8% to 98.8% under severe fade with zero false-positive relay quarantines. Across 16-to-128 node 2D grid, small-world, and random geometric topologies under 30% replay injection and active relay tampering, the defense sustains 98.0% delivery (3,722.9 to 19,402.5 fps), quarantines compromised relays at packet #3, blocks 100% of replays pre-AEAD, and verifies 8/8 formal security invariants across 372 property trials.

---

## 1. Introduction & Threat Model

In multi-hop IoT mesh protocols such as RPL (RFC 6550) and Thread/IEEE 802.15.4, datagrams traverse untrusted intermediate forwarders before reaching a border router or sink. Deploying only hop-by-hop link encryption allows any compromised relay to inspect or modify application payloads. Conversely, applying end-to-end AEAD alone leaves mutable routing fields (`hop_count`, `ttl`, `prev_hop`, `next_hop`) unprotected against rank spoofing and TTL-reset loops documented in RFC 7416.

Wireless links introduce a second operational constraint. Burst fading (modeled by a two-state Gilbert-Elliott Markov chain) and IEEE 802.15.4 unslotted CSMA/CA hidden-node collisions cause packet loss and ACK drops over multi-hop paths. Unreliable forwarding collapses end-to-end PDR as $(1 - p_{\text{hop}})^H$, while naive link-layer retries risk either triggering false-positive replay-based trust penalties or permitting unauthenticated ACK spoofing.

We model an active mesh adversary $\mathcal{A}$ controlling external transmitters and up to $f$ compromised intermediate relays capable of:
1. **Hop-Count & TTL Tampering**: Resetting `hop_count = 0` (sinkhole rank spoofing) or inflating `ttl = 255` to sustain routing loops.
2. **Relay Payload Mutation**: Flipping ciphertext or immutable header bits in transit even while holding valid pairwise neighbor link keys.
3. **Multi-Hop Replay Storms**: Re-injecting captured valid frames across mesh links at 35%--80% flood ratios to amplify relay forwarding and destination AEAD CPU load.
4. **Sybil Join Floods**: Injecting bursts of spoofed `node_id` join requests with invalid signatures to exhaust Ed25519 (RFC 8032) verification budgets and neighbor tables.
5. **Control-Plane Spoofing**: Injecting forged Hop-Link ACKs to induce silent packet drops and forged quarantine notices to isolate honest relays.

---

## 2. Dual-Layer Protocol & Self-Healing Architecture

### 2.1 Wire Framing & Cryptographic Separation
Each wire frame partitions immutable end-to-end metadata from mutable per-hop routing fields:
- **Immutable `E2EHeader` (22 B, `!HHIIHQ`)**: Encodes `version`, `cipher_id`, `src_id`, `dst_id`, `epoch`, and 64-bit `seq_num`. Passed verbatim as AEAD Associated Data (`AAD`) to `AES_128_CCM` (RFC 8152), `AES_256_GCM` (RFC 5116), or `CHACHA20_POLY1305` (RFC 8439), with deterministic XOR-IV nonces derived via HKDF-SHA256 (RFC 5869).
- **Mutable `HopHeader` (10 B, `!IIBB`)**: Encodes `prev_hop`, `next_hop`, `hop_count`, and `ttl`. Relays update only these 10 bytes (`hop_count + 1`, `ttl - 1`) without possessing end-to-end decryption keys.
- **Pairwise Hop-Link MAC (16 B)**: Truncated `HMAC-SHA256` computed over `E2EHeader || HopHeader || Ciphertext || E2E_Tag` using a 256-bit link key derived via X25519 (RFC 7748) and HKDF-SHA256 sorted by canonical neighbor IDs. Binding the Hop-Link MAC across both the mutable hop header and the E2E ciphertext prevents hop-header transplantation across frames.

### 2.2 Stateful Admission, Pre-Ed25519 Sybil Filtering & Quarantine
`MeshDefenseNode` enforces five sequential checks prior to forwarding or E2E AEAD decryption: (1) quarantined-neighbor rejection (`QUARANTINED_RELAY`), (2) TTL and `max_hops` bounds (`TTL_EXPIRED`, `HOP_LIMIT_EXCEEDED`), (3) Hop-Link MAC verification (`HOP_LINK_MAC_INVALID`), (4) $O(1)$ `OrderedDict` LRU deduplication keyed by `(src_id, epoch, seq_num)` dropping multi-hop replay storms (`DUPLICATE_SEQ_LOOP`) and hop-count regressions (`HOP_MONOTONICITY_VIOLATION`) at Hop 1, and (5) E2E AEAD authentication with post-verification dedup commitment.

For mesh admission, `SybilJoinLimiter` checks a stateless 16-byte `HMAC-SHA256` cookie and trusted identity registry before allocating per-node token buckets or invoking Ed25519 verification, preventing both CPU exhaustion and neighbor-table memory growth under random spoofed `node_id` floods. Whenever a relay accumulates `quarantine_threshold = 3` MAC, monotonicity, or E2E tag violations in `RelayTrustTracker`, the sink quarantines the node and BFS shortest-path routing detours around the faulty link.

### 2.3 Isolated Selector Daemons, Authenticated ARQ & Signed Quarantine Control
To validate multi-hop behavior over real kernel sockets without touching host wireless interfaces, `MeshDaemonNode` runs an independent `selectors.DefaultSelector` event loop bound strictly to a private temporary `AF_UNIX` `SOCK_DGRAM` socket or `127.0.0.1` loopback UDP socket. To prevent head-of-line blocking during link retransmissions, the RX selector loop handles inbound frames, ACK verification, and quarantine control non-blockingly while an asynchronous TX worker manages bounded Hop-Link ARQ (`max_retries`, `ack_timeout_s`).

Two compact control frames secure the link and routing planes:
- **38-Byte `HopAckFrame` (`!4sIIHQ16s`)**: Carries magic `MACK`, `ack_src`, `ack_dst`, `epoch`, `seq_num`, and a 16-byte pairwise `HMAC-SHA256` tag. Because `38 < 64` (`MIN_MESH_FRAME_LEN`), control ACKs demultiplex unambiguously from data frames. When a returning ACK drops on the wireless link, the upstream retry triggers `DUPLICATE_SEQ_LOOP` with `hop_mac_verified == True` at the downstream node; the receiver suppresses redundant forwarding and E2E decryption while re-emitting the `HopAckFrame`, distinguishing benign ACK-loss retries from Byzantine hop-count regressions (`FP = 0`).
- **84-Byte `QuarantineNotice` (`!4sIIQ64s`)**: Carries magic `MQNT`, `reporter_id`, `suspect_id`, `timestamp_ns`, and a 64-byte Ed25519 signature verified against `trusted_ed25519_pubs` prior to updating `RelayTrustTracker.quarantined`. This prevents unauthenticated peers from forging quarantine announcements to blackhole honest relays.

### 2.4 Key-Evolving Mesh Epochs & Node Revocation Lists
Static session keys expose prior traffic if a device is physically captured and allow evicted nodes to continue decrypting group frames. To bound compromise windows and enforce post-revocation secrecy, `KeyEvolvingEpochSchedule` combines one-way `HKDF-SHA256` key chaining with ephemeral X25519 Post-Compromise Security (PCS) ratcheting:

$$K_{\text{epoch}}^{(e)}, C^{(e)} = \text{HKDF}_{64}\!\left(\text{salt}=C^{(e-1)},\ \text{ikm}=\text{X25519}(sk_{\text{eph}}, pk_{\text{eph}}),\ \text{info}=\text{"mesh-pcs-epoch-v2:"} \| e\right)$$

Before any scalar multiplication, `validate_x25519_public_bytes` masks bit 255 and rejects all 14 canonical RFC 7748 Section 6.1 Curve25519 low-order torsion points, followed by constant-time zero shared-secret verification. Advancing beyond `retain_grace_epochs` invokes `purge_epochs_below` to delete retired `E2ESessionMaterial` keys from memory, providing Forward Secrecy (FS) while rejecting late replays pre-AEAD with `STALE_EPOCH_KEY`.

Two Ed25519-signed control frames govern membership and rekeying:
- **92-Byte `NodeRevocationNotice` (`!4sIIHIHQ64s`, magic `MNRV`)**: Carries a monotonic `crl_seq` and `effective_epoch` into `NodeRevocationList`, rejecting stale CRL rollbacks and untrusted issuers. Revoked nodes are purged from link and E2E tables, bypassed in BFS routing, and dropped pre-AEAD (`REVOKED_NODE`) in both forwarding and `SybilJoinLimiter`.
- **116-Byte `EpochRekeyNotice` (`!4sIHHQ32s64s`, magic `MRKY`)**: Announces a new epoch and coordinator ephemeral X25519 public key (`validate_x25519_public_bytes` checked), paired with per-member `EpochKeyEnvelope`s wrapped under `X25519 + HKDF-SHA256 + ChaCha20-Poly1305` exclusively for non-revoked nodes via `GroupRekeyDistributor`.

### 2.5 Formal Security Invariants & Complexity Analysis
To verify that the protocol layers compose without state-machine bypasses, `MeshDefenseNode` guards its deduplication LRU, trust table, and telemetry behind a reentrant `threading.RLock`, while `MeshSecurityProofAuditor` verifies eight formal invariants (`INV-1` to `INV-8`):
1. **INV-1 (E2E Non-Malleability)**: Bit mutations across `E2EHeader`, ciphertext, or AEAD tag fail authentication across all three cipher suites without committing `BoundedDedupCache`.
2. **INV-2 (Hop-Link Binding)**: Mutating `HopHeader` fields or transplanting valid `(HopHeader, HopMAC)` pairs across frames fails pre-AEAD (`HOP_LINK_MAC_INVALID` / `UNTRUSTED_RELAY`).
3. **INV-3 (Pre-AEAD Deduplication & Sinkhole Guard)**: Replays (`DUPLICATE_SEQ_LOOP`) and hop-count regressions (`HOP_MONOTONICITY_VIOLATION`) drop before forwarding or E2E decryption, while invalid-MAC frames never poison the LRU cache.
4. **INV-4 (Pre-Ed25519 Sybil Isolation)**: Invalid cookies, revoked peers, and unregistered IDs drop before allocating token buckets or invoking Ed25519.
5. **INV-5 (ARQ vs. Quarantine Separation)**: Pairwise `HopAckFrame` MACs drop spoofed ACKs, Ed25519 `QuarantineNotice` checks reject forged isolations, and benign ACK-loss retries emit re-ACKs at zero false-positive violations.
6. **INV-6 (Curve25519 Torsion & HKDF Domain Separation)**: All 14 canonical RFC 7748 Section 6.1 torsion points fail pre-ECDH, while HKDF info strings separate keys across `(src, dst, epoch, cipher)`.
7. **INV-7 (Forward Secrecy & PCS Healing)**: Retired secrets below `min_active_epoch` are purged (`STALE_EPOCH_KEY`), and an ephemeral X25519 ratchet heals prior chaining-key capture.
8. **INV-8 (Monotonic NRL & Revocation Secrecy)**: Stale `crl_seq` rollbacks fail verification, revoked nodes are excluded from `EpochKeyEnvelope` wrapping, and post-revocation frames drop pre-AEAD (`REVOKED_NODE`).

Wire overhead is fixed at 64 bytes per data frame (22 B `E2EHeader` + 10 B `HopHeader` + 16 B AEAD tag + 16 B Hop-Link MAC), independent of mesh diameter $D$. Per-hop forwarding runs in $O(1)$ time with $O(C)$ bounded dedup memory ($C = 4096$ entries), whereas `GroupRekeyDistributor` scales linearly as $O(N - R)$ X25519 wraps for $N$ members and $R$ revoked nodes.

---

## 3. Empirical Evaluation

All benchmarks ran on a 16-core Intel Core Ultra 9 285H under Linux `7.0.0-44-generic` (Python 3.14.4, OpenSSL C bindings via `cryptography`) across in-memory mesh graphs, isolated `AF_UNIX` `SOCK_DGRAM` channels, and `127.0.0.1` loopback UDP sockets. Host wireless interface `wlo1` remained untouched.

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

Relay hop re-wrapping completes in 4.76--6.09 $\mu$s without invoking E2E decryption. End-to-end 4-hop synchronous `AF_UNIX` `SOCK_DGRAM` forwarding sustains 9,769.0 to 10,171.3 pkt/s at 256 B payloads.

### 3.2 Replay Storm, Sybil Join Flood & Self-Healing Recovery
- **80% 4-Hop Replay Storm (5,000 frames, 1,024 B)**: Without pre-AEAD deduplication, 4-hop forwarding executed 20,000 hop checks and 5,000 E2E AEAD decryptions in 237.96 ms (`AES_128_CCM`) and 231.42 ms (`CHACHA20_POLY1305`). Hop-1 `BoundedDedupCache` blocked **4,000/4,000 (100%)** replayed frames prior to forwarding, reducing E2E AEAD invocations to 1,000 and cutting total mesh CPU time by **67.9%** (76.34 ms) and **67.0%** (76.27 ms).
- **85% Sybil Join Flood (2,000 requests)**: Baseline Ed25519-first admission executed 2,000 signature checks in 45.42 ms. Stateless cookie filtering in `SybilJoinLimiter` blocked **1,700/1,700 (100%)** Sybil requests before Curve25519/Ed25519 verification, reducing Ed25519 invocations by **85.0%** (to 300), cutting wall time by 13.4% (39.33 ms) on x86_64 while preserving 300/300 valid joins.
- **Rogue-Relay Quarantine & Rerouting (500 packets)**: When compromised Relay 4 flipped E2E ciphertext bits while re-signing valid Hop-Link MACs, `RelayTrustTracker` quarantined Relay 4 at packet #3 and BFS rerouting recovered **497/500 (99.4%)** end-to-end packet delivery in 27.57 ms total wall time.

### 3.3 Selector Daemon Baselines & Concurrent Multi-Flow Scaling
Across 500 256-byte packets over 4-hop `MeshDaemonCluster` daemons on a clean channel:

| Transport Mode | Cipher Suite | Hop-Link ARQ | PDR (%) | Throughput (fps) | P50 ($\mu$s) | P95 ($\mu$s) | P99 ($\mu$s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `af_unix_dgram` | `AES_256_GCM` | Off | 100.0 | 738.2 | 1,099.4 | 1,227.1 | 1,290.1 |
| `af_unix_dgram` | `AES_256_GCM` | On | 100.0 | 357.8 | 2,391.6 | 3,065.2 | 3,385.4 |
| `af_unix_dgram` | `CHACHA20_POLY1305` | Off | 100.0 | 779.8 | 1,071.8 | 1,192.3 | 1,239.2 |
| `af_unix_dgram` | `CHACHA20_POLY1305` | On | 100.0 | 375.0 | 2,235.2 | 2,983.3 | 3,470.9 |
| `loopback_udp` | `AES_256_GCM` | Off | 100.0 | 732.2 | 1,140.4 | 1,235.9 | 1,302.9 |
| `loopback_udp` | `AES_256_GCM` | On | 100.0 | 307.6 | 2,775.1 | 3,802.9 | 4,340.2 |
| `loopback_udp` | `CHACHA20_POLY1305` | Off | 100.0 | 529.0 | 1,517.5 | 2,164.7 | 2,269.0 |
| `loopback_udp` | `CHACHA20_POLY1305` | On | 100.0 | 328.3 | 2,607.2 | 3,525.3 | 3,857.5 |

In concurrent scaling sweeps (`127.0.0.1` `loopback_udp`, 400 frames, `CHACHA20_POLY1305`, ARQ enabled), aggregate delivery rose slightly from 324.7 fps (`w=1`, `P50=2,624.1` $\mu$s, `P99=3,918.4` $\mu$s) to 347.2 fps (`w=4`, `P50=10,369.1` $\mu$s) and 363.5 fps (`w=8`, `P50=20,399.6` $\mu$s, `P99=31,553.0` $\mu$s) while holding 100.0% PDR across all worker counts due to serialized per-relay TX ARQ queuing.

### 3.4 Gilbert-Elliott Fade, CSMA/CA Collision & Combined Adversarial Stress
We evaluated 250-packet 4-worker `AF_UNIX_DGRAM` flows across three Gilbert-Elliott fade and IEEE 802.15.4 unslotted CSMA/CA (`macMinBE=3`, `macMaxBE=5`, `macMaxCSMABackoffs=4`) stress tiers:

| Wireless Stress Tier | No-ARQ PDR (Delivered) | Hop-ARQ PDR (Delivered) | ARQ Retries | Pre-AEAD Replays Suppressed | Hop-ARQ P50 / P99 ($\mu$s) | FP Quarantines |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Mild (2% fade, 2% coll, 5% ACK loss) | 84.8% (212/250) | **100.0%** (250/250) | 93 | 48 | 16,482.7 / 46,120.1 | **0** |
| Moderate (5% fade, 5% coll, 10% ACK loss) | 59.2% (148/250) | **100.0%** (250/250) | 284 | 111 | 29,488.7 / 89,715.9 | **0** |
| Severe (10% fade, 8% coll, 15% ACK loss) | 34.8% (87/250) | **98.8%** (247/250) | 463 | 173 | 41,211.9 / 121,872.3 | **0** |

Under moderate and severe burst loss, unacknowledged 4-hop forwarding drops to 59.2% and 34.8% PDR, whereas authenticated Hop-Link ARQ (`max_retries=3`, `ack_timeout_s=12 ms`) recovers **100.0%** and **98.8%** delivery while `BoundedDedupCache` absorbs all 111 and 173 ACK-loss duplicate frames pre-AEAD without falsely quarantining any honest relay.

Finally, in a combined 300-packet `127.0.0.1` `loopback_udp` stress run (`AES_256_GCM`, Gilbert-Elliott `p_GB=0.06`, `loss_B=0.35`, 4% CSMA collision, 8% ACK loss, Relay 4 tampering, 35% socket replay storm, 25% spoofed Hop-ACKs, and 20 forged `QuarantineNotice`s), the daemon cluster quarantined Relay 4 (`FP=0`), propagated 6 Ed25519-verified quarantine notices, rejected **20/20** forged notices, blocked **321** spoofed ACKs and **554** pre-AEAD replays, executed 235 Hop-ARQ retries, and delivered **297/300 (99.0%)** packets (`P50=3,859.2` $\mu$s, `P99=39,139.3` $\mu$s).

### 3.5 Key-Evolving Epochs, Compromise Audits & Live Node Revocation
The table below summarizes OpenSSL C microbenchmarks and `GroupRekeyDistributor` scaling with one revoked node excluded across $N \in \{8, 16, 32, 64\}$ mesh members:

| Operation / Network Size | Mean Latency ($\mu$s) | P99 Latency ($\mu$s) | Throughput / Member Cost |
| :--- | :--- | :--- | :--- |
| Symmetric HKDF Epoch Step | 8.83 | 14.99 | 113,207.9 ops/s |
| X25519 PCS Ratchet (ECDH only) | 61.12 | 73.56 | 16,360.1 ops/s |
| X25519 PCS Ratchet (with Keygen) | 114.01 | 139.09 | 8,771.2 ops/s |
| `EpochRekeyCodec` Sign / Verify (116 B) | 46.38 / 112.85 | -- | -- |
| `NodeRevocationCodec` Verify (92 B) | 109.29 | -- | -- |
| `GroupRekeyDistributor` ($N=8$, 7 active) | 536.37 | -- | 61.42 $\mu$s/member unwrap |
| `GroupRekeyDistributor` ($N=16$, 15 active) | 1,020.54 | -- | 61.51 $\mu$s/member unwrap |
| `GroupRekeyDistributor` ($N=32$, 31 active) | 2,008.94 | -- | 60.97 $\mu$s/member unwrap |
| `GroupRekeyDistributor` ($N=64$, 63 active) | 3,985.02 | -- | 61.86 $\mu$s/member unwrap |

In `EpochCompromiseAuditHarness` (200 frames/epoch), `validate_x25519_public_bytes` rejected **14/14** RFC 7748 small-subgroup torsion vectors. Under simulated Epoch 2 state capture, purged Epoch 1 traffic remained protected (**200/200** blocked, FS). Whereas symmetric-only Epoch 3 traffic remained exposed (**200/200**) to the captured chaining key, executing a single X25519 ephemeral PCS ratchet restored confidentiality completely at Epoch 4 (**200/200** blocked). Revoking Relay 4 excluded it from Epoch 5 `EpochKeyEnvelope` wrapping and dropped **20/20** post-revocation frames pre-AEAD.

Across 450-packet live multi-epoch daemon runs (Epochs $1 \to 2 \to 3$, Hop-Link ARQ enabled, mid-flight Relay 4 revocation, 20 forged `EpochRekeyNotice`s, 20 forged `NodeRevocationNotice`s, 50 stale Epoch 1 replays, and 30 post-revocation probes), `AF_UNIX_DGRAM` and `127.0.0.1` `LOOPBACK_UDP` both sustained **100.0% (450/450)** PDR (`352.4` and `343.8` fps for `AES_256_GCM`, `P50=2,236.9` and `2,317.6` $\mu$s; `318.8` and `321.4` fps for `CHACHA20_POLY1305`), while rejecting **40/40** forged control frames, **50/50** stale-epoch replays (`STALE_EPOCH_KEY`), and **30/30** post-revocation probes (`REVOKED_NODE`).

### 3.6 Multi-Trial Quantile Dispersion & 95% Confidence Intervals
To characterize tail latency and jitter stability, `MeshScaleDispersionAnalyzer` executed 20 independent trials of 200 frames across payload sizes from 64 B to 4,096 B and 20 trials of epoch/group-rekey operations up to $N=128$ members:

| Operation / Payload | Mean ($\mu$s) | Student-$t$ 95% CI ($\mu$s) | P50 / IQR ($\mu$s) | P99 ($\mu$s) | CV / P99:P50 | Throughput |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `AES_128_CCM` 1,024 B Seal / Rewrap | 8.40 / 5.95 | [8.28, 8.52] / [5.84, 6.06] | 8.32 (0.13) / 5.87 (0.06) | 9.15 / 6.76 | 0.030 (1.10x) / 0.040 (1.15x) | 116.3 / 164.2 MiB/s |
| `AES_256_GCM` 1,024 B Seal / Rewrap | 7.10 / 5.87 | [7.07, 7.12] / [5.85, 5.90] | 7.09 (0.05) / 5.87 (0.08) | 7.21 / 5.97 | 0.007 (1.02x) / 0.009 (1.02x) | 137.6 / 166.2 MiB/s |
| `CHACHA20_POLY1305` 1,024 B Seal / Rewrap | 7.96 / 5.99 | [7.74, 8.17] / [5.87, 6.11] | 7.82 (0.15) / 5.89 (0.11) | 9.54 / 6.75 | 0.058 (1.22x) / 0.042 (1.15x) | 122.7 / 163.0 MiB/s |
| `AES_256_GCM` 4,096 B Seal / Open | 9.63 / 9.33 | [9.58, 9.67] / [9.29, 9.36] | 9.62 (0.13) / 9.31 (0.10) | 9.83 / 9.44 | 0.010 (1.02x) / 0.008 (1.01x) | 405.7 / 418.8 MiB/s |
| Symmetric HKDF Epoch Step | 5.97 | [5.76, 6.18] | 5.79 (0.17) | 7.28 | 0.075 / 1.26x | -- |
| X25519 PCS Ratchet (ECDH / w/ Keygen) | 62.59 / 104.80 | [61.36, 63.83] / [103.12, 106.48] | 61.73 (2.53) / 103.27 (3.15) | 69.44 / 114.01 | 0.042 (1.12x) / 0.034 (1.10x) | -- |
| `GroupRekeyDistributor` $N=16$ | 1,042.58 | [1,028.12, 1,057.04] | 1,036.04 (47.16) | 1,122.28 | 0.030 / 1.08x | -- |
| `GroupRekeyDistributor` $N=128$ | 8,095.92 | [8,019.15, 8,172.69] | 8,037.60 (234.33) | 8,452.24 | 0.020 / 1.05x | -- |

At 1,024 B payloads, `AES_256_GCM` exhibits tight dispersion (`CV=0.007`, `P99/P50=1.02x`). Across $N=16..128$ members, `GroupRekeyDistributor` scales linearly at ~63.7 $\mu$s per active envelope with sub-3.6% coefficient of variation (`CV=0.020` at $N=128$).

### 3.7 Multi-Topology Scale Sweeps (16 to 128 Nodes) & Concurrent Contention
We evaluated end-to-end mesh construction, 150-packet multi-hop delivery (`AES_256_GCM`, 256 B), 30% Hop-1 replay injection (45 replays), and penultimate-relay tampering across three distinct topologies scaled from $N=16$ to $N=128$ nodes:

| Topology | $N$ ($E$, Avg Deg) | Hops (Prim $\to$ Reroute) | Setup (ms) | Throughput (fps) | P50 / IQR ($\mu$s) | P99 ($\mu$s, P99/P50) | PDR / Replays |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `grid_2d` | 16 (29, 3.62) | 3 $\to$ 5 | 5.0 | 13,901.6 | 74.7 (4.3) | 93.9 (1.26x) | 98.0% / 45/45 |
| `grid_2d` | 32 (63, 3.94) | 7 $\to$ 7 | 10.4 | 10,055.6 | 104.1 (2.8) | 118.7 (1.14x) | 98.0% / 45/45 |
| `grid_2d` | 64 (137, 4.28) | 7 $\to$ 9 | 22.1 | 7,208.5 | 139.4 (4.6) | 153.3 (1.10x) | 98.0% / 45/45 |
| `grid_2d` | 128 (285, 4.45) | 15 $\to$ 15 | 45.1 | 4,221.1 | 234.8 (4.3) | 247.4 (1.05x) | 98.0% / 45/45 |
| `small_world` | 16 (36, 4.50) | 3 $\to$ 3 | 6.0 | 19,402.5 | 51.6 (2.5) | 61.6 (1.20x) | 98.0% / 45/45 |
| `small_world` | 32 (72, 4.50) | 4 $\to$ 4 | 11.6 | 13,704.5 | 71.0 (1.8) | 79.6 (1.12x) | 98.0% / 45/45 |
| `small_world` | 64 (144, 4.50) | 6 $\to$ 6 | 22.7 | 8,713.1 | 108.8 (2.9) | 119.6 (1.10x) | 98.0% / 45/45 |
| `small_world` | 128 (288, 4.50) | 8 $\to$ 8 | 45.6 | 5,561.7 | 161.5 (3.3) | 174.2 (1.08x) | 98.0% / 45/45 |
| `random_geometric` | 16 (71, 8.88) | 3 $\to$ 3 | 10.2 | 17,938.1 | 54.3 (2.4) | 64.0 (1.18x) | 98.0% / 45/45 |
| `random_geometric` | 32 (202, 12.62) | 4 $\to$ 4 | 26.7 | 11,765.3 | 79.0 (2.9) | 90.7 (1.15x) | 98.0% / 45/45 |
| `random_geometric` | 64 (500, 15.62) | 5 $\to$ 5 | 64.4 | 6,816.1 | 124.5 (4.0) | 137.6 (1.11x) | 98.0% / 45/45 |
| `random_geometric` | 128 (787, 12.30) | 10 $\to$ 10 | 103.9 | 3,722.9 | 229.2 (8.6) | 259.3 (1.13x) | 98.0% / 45/45 |

Every configuration across all three topology families achieved **98.0% (147/150)** delivery (losing only the initial 3 tampered packets required to cross `quarantine_threshold = 3`) and blocked **45/45 (100%)** replayed frames pre-AEAD. Because `small_world` chordal shortcuts cap diameter at 8 hops at $N=128$ versus 15 hops in `grid_2d`, `small_world` sustains 31.8% higher forwarding throughput at 128 nodes (5,561.7 fps vs. 4,221.1 fps), while `P99/P50` remains tightly bounded below `1.26x` across all 12 topology-scale pairs.

In a shared 32-node `grid_2d` concurrent thread-contention sweep (16 concurrent flows, 1,600 valid frames + 320 Hop-1 replays), all worker counts $w \in \{1, 2, 4, 8, 16\}$ preserved 1,600/1,600 valid deliveries and 320/320 pre-AEAD replay drops under `MeshDefenseNode._lock`. Single-threaded execution ($w=1$) achieved 9,705.7 fps (`wall=197.82 ms`, `P50=98.7` $\mu$s, `P99=226.5` $\mu$s, `P99/P50=2.30x`), whereas shared `RLock` and Python GIL contention raised P99 tail latency to 5,566.0 $\mu$s (`w=2`, 7,446.8 fps), 12,079.8 $\mu$s (`w=4`, 7,904.3 fps), 22,420.1 $\mu$s (`w=8`, 4,386.0 fps), and 9,815.7 $\mu$s (`w=16`, 4,002.2 fps, `P99/P50=57.79x`). This motivates event-loop sharding per radio interface (as implemented in `MeshDaemonNode`) rather than cross-thread shared lock contention on a single relay state object.

### 3.8 Formal 8-Invariant Security Audit Summary
Executing `MeshSecurityProofAuditor.run_full_audit()` verified **8/8 (100%)** invariants over **372** deterministic property checks: `INV-1` (30/30 E2E bit-mutations rejected across 3 AEAD suites), `INV-2` (27/27 HopHeader mutations and cross-frame transplants rejected pre-AEAD), `INV-3` (20/20 replays and 20/20 sinkhole hop regressions blocked with unpoisoned LRU), `INV-4` (90/90 Sybil/revoked/unknown joins blocked pre-Ed25519 with only 1 bucket allocated), `INV-5` (20/20 spoofed ACKs and 20/20 forged quarantine notices rejected, `arq_fp=0`), `INV-6` (14/14 RFC 7748 torsion vectors rejected, 24/24 disjoint HKDF keys), `INV-7` (25/25 FS past frames and 25/25 PCS healed frames blocked), and `INV-8` (3/3 CRL rollbacks rejected, revoked node excluded, 15/15 post-revocation frames dropped pre-AEAD).

---

## 4. Conclusion
Decoupling immutable E2E AEAD headers from per-hop X25519-derived `HMAC-SHA256` routing tags prevents intermediate payload exposure and hop-count/TTL tampering simultaneously. Combining Hop-1 $O(1)$ deduplication, stateless HMAC cookie Sybil filtering, authenticated Hop-Link ARQ, Ed25519-signed relay quarantine, and X25519 key-evolving epochs with monotonic Node Revocation Lists reduces multi-hop replay CPU load by 67.0%--67.9%, eliminates 85% of forged Ed25519 signature work, sustains 98.8%--100.0% delivery across severe Gilbert-Elliott fades and CSMA/CA collisions with zero false-positive quarantines, scales cleanly to 128-node multi-topology meshes at 98.0% self-healing PDR, and verifies 8/8 formal security invariants across 372 property trials.
