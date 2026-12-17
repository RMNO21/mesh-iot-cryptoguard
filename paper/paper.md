# Dual-Layer Authenticated Routing, Sybil Admission Control, and Self-Healing Defense for Encrypted IoT Mesh Networks

**Author**: Raman Tondro (RMNO21) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on IoT & Wireless Network Security

---

## Abstract
Low-power IoT mesh networks rely on intermediate nodes to forward datagrams across multiple wireless hops. Single-layer link encryption exposes end-to-end payloads to compromised relays, while pure end-to-end encryption leaves hop-count and time-to-live (TTL) fields unauthenticated, enabling sinkhole rank downgrades, forwarding loops, multi-hop replay storms, and Ed25519 Sybil join floods. Static epoch secrets also fail to bound passive key-compromise exposure or exclude revoked devices from subsequent traffic. We present **Mesh-IoT-CryptoGuard**, pairing end-to-end Authenticated Encryption with Associated Data (AEAD: `AES-128-CCM`, `AES-256-GCM`, `ChaCha20-Poly1305`) with X25519-derived `HMAC-SHA256` Hop-Link MACs, an $O(1)$ pre-AEAD loop deduplication cache, stateless HMAC cookie Sybil filtering, authenticated Hop-Link Automatic Repeat Request (ARQ), Ed25519-signed relay quarantine propagation, and key-evolving X25519 mesh epochs with monotonic Node Revocation Lists (NRLs). On a 16-core Intel Core Ultra 9 285H (Linux `7.0.0-44-generic`, OpenSSL C) with isolated `AF_UNIX` `SOCK_DGRAM` and `127.0.0.1` loopback UDP selector daemons, 20-trial sweeps at 1,024 B seal in 7.10 $\mu$s (`AES-256-GCM`, 95% CI [7.07, 7.12] $\mu$s, 137.6 MiB/s), 7.96 $\mu$s (`ChaCha20-Poly1305`, 122.7 MiB/s), and 8.40 $\mu$s (`AES-128-CCM`, 116.3 MiB/s). Under a 5,000-frame, 4-hop 80% replay storm, Hop-1 deduplication blocks 4,000/4,000 replays and cuts mesh CPU time by 67.0%--67.9%, while stateless cookie admission eliminates 85.0% of forged Ed25519 checks. Across Gilbert-Elliott burst fades and IEEE 802.15.4 CSMA/CA collisions, authenticated Hop-Link ARQ raises 4-hop Packet Delivery Ratio (PDR) from 59.2% to 100.0% under moderate fade and from 34.8% to 98.8% under severe fade with zero false-positive quarantines. Across 16-to-128 node 2D grid, small-world, and random geometric meshes under 30% replay injection and relay tampering, the defense sustains 98.0% self-healing PDR (3,722.9 to 19,402.5 fps), blocks 100% of replays pre-AEAD, and passes 8/8 security invariants across 372 automated property trials.

---

## 1. Introduction

In multi-hop IoT mesh protocols such as RPL (RFC 6550), 6LoWPAN (RFC 6282), and Thread over IEEE 802.15.4, datagrams traverse untrusted intermediate forwarders before reaching a border router. Deploying security at a single layer leaves a structural gap. Pure hop-by-hop link encryption exposes application payloads to compromised relays, whereas pure end-to-end AEAD leaves mutable routing fields (`hop_count`, `ttl`, `prev_hop`, `next_hop`) unprotected against rank spoofing and TTL-reset loops documented in RFC 7416.

Wireless channels compound these adversarial risks. Burst noise modeled by two-state Gilbert-Elliott Markov chains interacts with IEEE 802.15.4 unslotted CSMA/CA backoff and hidden-node collisions to drop both data frames and link acknowledgements. Without hop-by-hop recovery, end-to-end PDR decays geometrically as $(1 - p_{\text{hop}})^H$. Yet naive link-layer retries risk either permitting unauthenticated ACK spoofing or triggering false-positive replay-based trust penalties. Long-lived deployments also require Forward Secrecy (FS), Post-Compromise Security (PCS), and admission-plane resilience against Sybil join floods.

### Contributions
1. **Dual-Layer Wire Architecture and Pre-AEAD Defense**: Decouples immutable E2E AEAD framing (`AES-128-CCM`, `AES-256-GCM`, `ChaCha20-Poly1305`) from per-hop `HMAC-SHA256` link tags with fixed 64-byte overhead, paired with an $O(1)$ bounded deduplication cache and a stateless HMAC cookie gate prior to Ed25519 verification.
2. **Authenticated Hop-Link ARQ and Signed Quarantine**: Introduces a 38-byte `HMAC-SHA256` Hop-ACK frame and an 84-byte Ed25519-signed quarantine notice that distinguish benign ACK-loss retries from Byzantine tampering, restoring 98.8%--100.0% PDR with zero false-positive quarantines.
3. **Key-Evolving Epochs and Monotonic Revocation**: Integrates RFC 7748 torsion-point validation, Forward-Secret epoch purging, ephemeral X25519 PCS ratcheting, and monotonic Ed25519-signed Node Revocation Lists (NRLs) with revocation-aware key envelopes.
4. **Multi-Topology Empirical Evaluation and Property Audit**: Evaluates isolated kernel IPC selector daemons, 20-trial dispersion statistics, 16-to-128 node multi-topology scaling, multi-flow lock contention, and 372 automated property checks across 8 security invariants.

---

## 2. Background and Formal Threat Model

Low-power and lossy networks (LLNs) operate under strict 127-byte IEEE 802.15.4 MTU, CPU, and memory constraints. We model each wireless hop using Gilbert-Elliott two-state burst fading and IEEE 802.15.4 unslotted CSMA/CA (`macMinBE=3`, `macMaxBE=5`, `macMaxCSMABackoffs=4`).

We consider a probabilistic polynomial-time active adversary $\mathcal{A}$ controlling external radio transceivers and up to $f$ compromised internal relays capable of:
1. **Sinkhole and Loop Tampering**: Resetting `hop_count = 0` or inflating `ttl` to sustain forwarding loops.
2. **Rogue-Relay Payload Mutation**: Flipping E2E header, ciphertext, or tag bits while recomputing valid pairwise Hop-Link MACs.
3. **Multi-Hop Replay Storms**: Re-injecting captured valid frames at 30%--80% flood ratios.
4. **Sybil Join Floods**: Injecting bursts (up to 85%) of forged join requests to exhaust Ed25519 CPU budgets and rate-limiter memory.
5. **Control-Plane Forgery and Key Compromise**: Injecting spoofed Hop-Link ACKs, forged quarantine or revocation notices, RFC 7748 torsion points, and attempting to decrypt past or future epochs after transient key capture.

---

## 3. Related Work

| System / Standard | E2E AEAD | Per-Hop MAC | Pre-AEAD Dedup | Sybil Cookie | Auth ARQ / Quar. | FS / PCS Epochs | Monotonic NRL |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| SPINS (SNEP/uTESLA) | Partial | Symmetric | Counter | No | No | No | No |
| MiniSec | OCB-like | Network Key | Bloom/Counter | No | No | No | No |
| RPL Secure Mode | No | Link AES-CCM | Optional | No | No | No | No |
| SVELTE | No | No | IDS Heuristic | No | Alert Only | No | No |
| SecTrust-RPL | No | No | No | Trust Score | Trust Isolation | No | No |
| GINI-RPL | No | No | No | Gini Index | Heuristic | No | No |
| OSCORE (RFC 8613) | COSE AEAD | No | Replay Window | No | No | Static Context | No |
| DTLS 1.3 (RFC 9147) | AEAD | No | Anti-Replay | Cookie | Explicit ACK | Handshake FS | No |
| MLS (RFC 9420) | Group AEAD | No | Epoch/Gen | No | No | TreeKEM FS/PCS | Epoch Tree |
| **Mesh-IoT-CryptoGuard** | **3 AEAD Suites** | **X25519+HMAC** | **$O(1)$ Hop-1** | **Stateless HMAC** | **38B ACK / 84B Ed25519** | **HKDF+X25519 PCS** | **92B Ed25519** |

---

## 4. System and Protocol Design

### 4.1 Wire Framing & Cryptographic Separation
Each wire frame partitions immutable end-to-end metadata from mutable per-hop routing fields (64 B fixed overhead):
- **Immutable `E2EHeader` (22 B, `!HHIIHQ`)**: Encodes `version`, `cipher_id`, `src_id`, `dst_id`, `epoch`, and 64-bit `seq_num`. Passed verbatim as AEAD Associated Data (`AAD`) to `AES_128_CCM` (RFC 8152), `AES_256_GCM` (RFC 5116), or `CHACHA20_POLY1305` (RFC 8439), with deterministic XOR-IV nonces derived via HKDF-SHA256 (RFC 5869).
- **Mutable `HopHeader` (10 B, `!IIBB`)**: Encodes `prev_hop`, `next_hop`, `hop_count`, and `ttl`. Relays update only these 10 bytes (`hop_count + 1`, `ttl - 1`) without possessing E2E decryption keys.
- **Pairwise Hop-Link MAC (16 B)**: Truncated `HMAC-SHA256` computed over `E2EHeader || HopHeader || Ciphertext || E2E_Tag` using a 256-bit link key derived via X25519 (RFC 7748) and HKDF-SHA256 sorted by canonical neighbor IDs.

### 4.2 Five-Gate Pre-AEAD Admission & Sybil Filtering
Every node enforces five sequential checks prior to forwarding or E2E AEAD decryption: (1) quarantined-neighbor and NRL rejection (`QUARANTINED_RELAY`, `REVOKED_NODE`), (2) TTL and `max_hops` bounds (`TTL_EXPIRED`, `HOP_LIMIT_EXCEEDED`), (3) Hop-Link MAC verification (`HOP_LINK_MAC_INVALID`), (4) $O(1)$ `OrderedDict` LRU deduplication keyed by `(src_id, epoch, seq_num)` dropping multi-hop replay storms (`DUPLICATE_SEQ_LOOP`) and hop-count regressions (`HOP_MONOTONICITY_VIOLATION`) at Hop 1, and (5) E2E AEAD authentication with post-verification dedup commitment.

For mesh admission, `SybilJoinLimiter` checks a stateless 16-byte `HMAC-SHA256` cookie, NRL status, trusted identity registry, and per-node token bucket (`burst=8.0`, `refill=10.0/s`) before invoking Ed25519 verification. Whenever a relay accumulates `quarantine_threshold = 3` violations, the detecting node quarantines it and broadcasts an 84-byte Ed25519-signed quarantine notice, triggering BFS shortest-path rerouting.

### 4.3 Authenticated Hop-Link ARQ & Isolated Selector Daemons
`MeshDaemonNode` executes an independent `selectors.DefaultSelector` event loop bound strictly to a private temporary `AF_UNIX` `SOCK_DGRAM` socket or `127.0.0.1` loopback UDP socket, paired with an asynchronous TX ARQ worker. Two compact control frames secure the link and routing planes:
- **38-Byte `HopAckFrame` (`!4sIIHQ16s`, magic `MACK`)**: Authenticated via pairwise `HMAC-SHA256`. Because $38 < 64$, control ACKs demultiplex unambiguously from data frames. When a returning ACK drops, the upstream retry hits `DUPLICATE_SEQ_LOOP` with `hop_mac_verified == True`; the receiver suppresses redundant forwarding and E2E decryption while re-emitting the `HopAckFrame` (`FP = 0`).
- **84-Byte `QuarantineNotice` (`!4sIIQ64s`, magic `MQNT`)**: Signed by Ed25519 and verified against trusted peer keys before updating local quarantine sets.

### 4.4 Key-Evolving Mesh Epochs & Node Revocation Lists
`KeyEvolvingEpochSchedule` combines one-way `HKDF-SHA256` key chaining with ephemeral X25519 Post-Compromise Security (PCS) ratcheting:

$$K_{\text{epoch}}^{(e)}, C^{(e)} = \text{HKDF}_{64}\!\left(\text{salt}=C^{(e-1)},\ \text{ikm}=\text{X25519}(sk_{\text{eph}}, pk_{\text{eph}}),\ \text{info}=\text{"mesh-pcs-epoch-v2:"} \| e\right)$$

Prior to ECDH, `validate_x25519_public_bytes` masks bit 255 and rejects all 14 canonical RFC 7748 Section 6.1 Curve25519 low-order torsion points, followed by constant-time zero shared-secret verification. Advancing beyond `retain_grace_epochs` purges retired keys from memory (FS) and drops late replays pre-AEAD (`STALE_EPOCH_KEY`). Membership revocation uses a 92-byte Ed25519-signed `NodeRevocationNotice` (`MNRV`) enforcing monotonic `crl_seq` updates, and a 116-byte `EpochRekeyNotice` (`MRKY`) paired with per-member `EpochKeyEnvelope`s wrapped exclusively for non-revoked nodes.

---

## 5. Security Analysis

### 5.1 Cryptographic and Protocol Security Arguments
- **E2E Confidentiality and Non-Malleability**: Nonce-respecting AEAD (`AES-128-CCM`, `AES-256-GCM`, `ChaCha20-Poly1305`) keyed via HKDF-SHA256 with unique $(\text{epoch}_{16}, \text{seq}_{64})$ XOR-IV nonces and 22-byte `E2EHeader` AAD ensures that compromised relays cannot read plaintexts or forge tags.
- **Hop-Header Integrity and Anti-Transplantation**: Under EUF-CMA security of `HMAC-SHA256`, covering `E2EHeader || HopHeader || Ciphertext || E2E_Tag` prevents cross-frame `(HopHeader, HopMAC)` transplantation.
- **Pre-AEAD Loop and Sybil Isolation**: Placing Hop-Link MAC verification ahead of LRU lookup prevents cache poisoning, while stateless HMAC cookies isolate Ed25519 CPU and rate-limiter memory.
- **FS, PCS, and Monotonic Revocation**: Epoch key purging guarantees Forward Secrecy, ephemeral X25519 ratchets restore Post-Compromise Security, and monotonic `crl_seq` checks prevent revocation rollbacks.

### 5.2 Automated Property-Based Verification (`INV-1` to `INV-8`)
Rather than claiming a mechanized theorem-prover proof, we execute a deterministic property-based audit harness across 372 adversarial trials covering 8 invariants: `INV-1` (30/30 E2E bit-mutations rejected across 3 AEAD suites), `INV-2` (27/27 HopHeader mutations and cross-frame transplants rejected pre-AEAD), `INV-3` (62/62 replay, sinkhole regression, and unpoisoned-LRU checks), `INV-4` (90/90 Sybil/revoked/unknown joins blocked pre-Ed25519 with 1 bucket allocated), `INV-5` (40/40 spoofed ACKs and forged quarantine notices rejected, `arq_fp=0`), `INV-6` (38/38 RFC 7748 torsion rejections and disjoint HKDF keys), `INV-7` (50/50 FS past frames and PCS healed frames blocked), and `INV-8` (35/35 CRL rollback, revoked-node exclusion, and post-revocation pre-AEAD drops). All 8/8 invariants passed (372/372 trials).

---

## 6. Implementation and Experimental Setup

All benchmarks ran on a 16-core Intel Core Ultra 9 285H under Linux `7.0.0-44-generic` (Python 3.14.4, OpenSSL C bindings via `cryptography`) across in-memory mesh graphs, isolated `AF_UNIX` `SOCK_DGRAM` channels, and `127.0.0.1` loopback UDP sockets. Host wireless interface `wlo1` remained untouched. Symmetric AEAD, HMAC, HKDF, X25519, and Ed25519 execute in native OpenSSL C extensions, whereas frame parsing, LRU dictionary lookups, lock acquisition, and selector scheduling execute under the CPython GIL.

---

## 7. Empirical Evaluation

### 7.1 Dual-Layer Cipher & 4-Hop Transport Performance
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

Relay hop re-wrapping completes in 4.76--6.09 $\mu$s without invoking E2E decryption. `AES_256_GCM` achieves the lowest sealing latency due to Intel AES-NI and PCLMULQDQ pipelining, whereas `AES_128_CCM` incurs sequential CBC-MAC passes.

### 7.2 Replay Storm, Sybil Join Flood & Self-Healing Recovery
- **80% 4-Hop Replay Storm (5,000 frames, 1,024 B)**: Hop-1 `BoundedDedupCache` blocked **4,000/4,000 (100%)** replayed frames prior to forwarding, reducing E2E AEAD invocations from 5,000 to 1,000 and cutting total mesh CPU time by **67.9%** (`237.96 ms -> 76.34 ms` on `AES_128_CCM`) and **67.0%** (`231.42 ms -> 76.27 ms` on `CHACHA20_POLY1305`) because Hop-1 drops eliminate three downstream relay re-wraps plus one destination AEAD open.
- **85% Sybil Join Flood (2,000 requests)**: Stateless cookie filtering blocked **1,700/1,700 (100%)** Sybil requests before Ed25519 verification, reducing Ed25519 invocations by **85.0%** (to 300) and cutting wall time by 13.4% (45.42 ms to 39.33 ms) while preserving 300/300 valid joins.
- **Rogue-Relay Quarantine & Rerouting (500 packets)**: `RelayTrustTracker` quarantined Relay 4 at packet #3 and BFS rerouting recovered **497/500 (99.4%)** delivery in 27.57 ms.

### 7.3 Selector Daemon Baselines & Wireless Stress Recovery
On clean 4-hop `MeshDaemonCluster` baselines (500 packets, 256 B), `AF_UNIX_DGRAM` sustained 779.8 fps (`CHACHA20_POLY1305`, ARQ Off, P50 1,071.8 $\mu$s) and 375.0 fps with ARQ, while `127.0.0.1` `LOOPBACK_UDP` reached 732.2 fps (`AES_256_GCM`, ARQ Off) and 328.3 fps (`CHACHA20_POLY1305`, ARQ On). Enabling ARQ halves throughput because each hop awaits an explicit 38-byte `HopAckFrame` round-trip.

| Wireless Stress Tier (250 pkts, 4 workers) | No-ARQ PDR (Delivered) | Hop-ARQ PDR (Delivered) | ARQ Retries | Pre-AEAD Replays Suppressed | Hop-ARQ P50 / P99 ($\mu$s) | FP Quarantines |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Mild (2% fade, 2% coll, 5% ACK loss) | 84.8% (212/250) | **100.0%** (250/250) | 93 | 48 | 16,482.7 / 46,120.1 | **0** |
| Moderate (5% fade, 5% coll, 10% ACK loss) | 59.2% (148/250) | **100.0%** (250/250) | 284 | 111 | 29,488.7 / 89,715.9 | **0** |
| Severe (10% fade, 8% coll, 15% ACK loss) | 34.8% (87/250) | **98.8%** (247/250) | 463 | 173 | 41,211.9 / 121,872.3 | **0** |

In a combined 300-packet `127.0.0.1` `loopback_udp` stress run (`AES_256_GCM`, Gilbert-Elliott fades, 4% CSMA collision, 8% ACK loss, Relay 4 tampering, 35% replay storm, 25% spoofed Hop-ACKs, and 20 forged `QuarantineNotice`s), the cluster quarantined Relay 4 (`FP=0`), propagated 6 Ed25519-verified quarantine notices, rejected **20/20** forged notices, blocked **321** spoofed ACKs and **554** pre-AEAD replays, executed 235 Hop-ARQ retries, and delivered **297/300 (99.0%)** packets (`P50=3,859.2` $\mu$s, `P99=39,139.3` $\mu$s).

### 7.4 Key-Evolving Epochs, Dispersion & Multi-Topology Scaling
Symmetric HKDF epoch steps execute in 5.97--8.83 $\mu$s, X25519 PCS ratchets in 104.80--114.01 $\mu$s (with keygen), and `GroupRekeyDistributor` scales linearly from 536.37 $\mu$s ($N=8$) and 1,042.58 $\mu$s ($N=16$) to 8,095.92 $\mu$s ($N=128$, CV=0.020, P99/P50=1.05x). In live 450-packet multi-epoch daemon rotation (Epochs $1 \to 2 \to 3$, ARQ enabled, mid-flight Relay 4 revocation), both transports sustained **100.0% (450/450)** PDR while rejecting **40/40** forged control frames, **50/50** stale-epoch replays, and **30/30** post-revocation probes.

Across 16-to-128 node `grid_2d`, `small_world`, and `random_geometric` topologies (150 packets, 30% replay + tamper), all 12 configurations sustained **98.0% (147/150)** PDR and blocked **45/45** replays pre-AEAD with P99/P50 below 1.26x. At $N=128$, chordal shortcuts keep `small_world` paths to 8 hops versus 15 hops in `grid_2d`, yielding 31.8% higher throughput (5,561.7 vs. 4,221.1 fps). Under 16-flow concurrent thread contention on a 32-node grid, shared `RLock` and CPython GIL contention shifts P99/P50 from 2.30x at $w=1$ (9,705.7 fps) to 57.79x at $w=16$ (4,002.2 fps), motivating per-daemon event-loop sharding.

---

## 8. Discussion, Deployment, and Limitations

On IEEE 802.15.4 hardware (127-byte MTU), a 64-byte header leaves 63 bytes per unfragmented frame or pairs with 6LoWPAN fragmentation, while 38-byte ACKs, 84-byte quarantine notices, and 92-byte revocations each fit in a single frame. Limitations include single-host kernel IPC emulation with synthetic wireless models rather than 2.4 GHz RF hardware, $O(N-R)$ linear group rekey scaling (versus $O(\log N)$ TreeKEM for very large meshes), and property-based verification rather than mechanized Tamarin/ProVerif proofs.

---

## 9. Conclusion
Decoupling immutable E2E AEAD headers from per-hop X25519-derived `HMAC-SHA256` routing tags prevents intermediate payload exposure and hop-count/TTL tampering simultaneously. Combining Hop-1 $O(1)$ deduplication, stateless HMAC cookie Sybil filtering, authenticated Hop-Link ARQ, Ed25519-signed relay quarantine, and X25519 key-evolving epochs with monotonic Node Revocation Lists cuts multi-hop replay CPU by 67.0%--67.9%, eliminates 85.0% of forged Ed25519 work, sustains 98.8%--100.0% PDR across severe wireless fades with zero false-positive quarantines, scales to 128-node meshes at 98.0% self-healing PDR, and passes 8/8 security invariants across 372 automated property trials.
