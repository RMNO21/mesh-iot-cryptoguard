# Mesh-IoT-CryptoGuard: Dual-Layer Authenticated Routing, Sybil Admission Control & Self-Healing Defense

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Tests: 20 Passing](https://img.shields.io/badge/Tests-20_Passing-success.svg)](tests/)

**Mesh-IoT-CryptoGuard** implements and benchmarks a dual-layer Red/Blue cryptographic defense for multi-hop IoT mesh networks, preventing sinkhole hop-count tampering, TTL-reset loops, intermediate relay eavesdropping, multi-hop replay storms, and Ed25519 Sybil join floods across isolated kernel IPC daemons and stochastic wireless loss/collision channels.

```mermaid
flowchart LR
    A[Rogue Relay / Burst Loss<br/>Hop Spoof + 80% Replay] --> B[Hop-Link HMAC-SHA256<br/>X25519 + HKDF Pairwise Key]
    B --> C[O&#40;1&#41; Bounded Dedup Cache<br/>Hop-1 Pre-AEAD Drop + ARQ]
    C --> D[E2E AEAD + Signed Quarantine<br/>AES-CCM / AES-GCM / ChaCha20]
```

## Architecture

- **Adversarial Mesh Simulator & Stochastic Wireless Channel (`src/mesh_iot_cryptoguard/red_engine/`)**:
  - `MeshTopologySimulator` & `MeshAdversaryEngine`: Constructs multi-path virtual mesh graphs and isolated `AF_UNIX` `SOCK_DGRAM` multi-hop chains; injects sinkhole `hop_count`/TTL spoofing, rogue-relay ciphertext mutations with valid Hop-Link MACs, 80% multi-hop replay storms, and 85% Sybil join floods.
  - `StochasticWirelessChannel` & `MeshDaemonStressHarness`: Models Gilbert-Elliott 2-state burst fading, IEEE 802.15.4 unslotted CSMA/CA exponential backoff with hidden-node collisions, Hop-ACK loss, spoofed ACKs, and forged Ed25519 quarantine notices over real kernel IPC sockets.
  - `EpochCompromiseAuditHarness` & `EpochDaemonStressHarness`: Audits RFC 7748 small-subgroup torsion rejection, Forward Secrecy (FS), Post-Compromise Security (PCS), group-rekey exclusion, and live multi-epoch daemon rotation with forged control injection.
- **Stateful Mesh Defense & Isolated Daemon Cluster (`src/mesh_iot_cryptoguard/blue_engine/`)**:
  - `MeshIdentityManager` & `DualLayerMeshCodec`: Ed25519 (RFC 8032) node identities, X25519 (RFC 7748) pairwise link keys via HKDF-SHA256 (RFC 5869), immutable 22-byte E2E AAD framing (`AES_128_CCM`, `AES_256_GCM`, `CHACHA20_POLY1305`), and 16-byte Hop-Link `HMAC-SHA256` authentication.
  - `KeyEvolvingEpochSchedule`, `GroupRekeyDistributor` & `NodeRevocationList`: RFC 7748 torsion-point validation, Forward-Secret epoch purging, X25519 ephemeral PCS ratcheting, revocation-aware `EpochKeyEnvelope` wrapping, and monotonic-CRL Ed25519-signed `NodeRevocationNotice` (`92 B`) / `EpochRekeyNotice` (`116 B`) propagation.
  - `BoundedDedupCache`, `SybilJoinLimiter`, `RelayTrustTracker` & `MeshDefenseNode`: Hop-1 $O(1)$ loop/replay suppression pre-AEAD, stateless HMAC cookie admission before Ed25519 verification, and thresholded relay quarantine with shortest-path BFS rerouting.
  - `MeshDaemonNode` & `MeshDaemonCluster`: Independent `selectors.DefaultSelector`-driven daemons bound strictly to private `AF_UNIX` `SOCK_DGRAM` paths or `127.0.0.1` loopback UDP sockets, featuring HMAC-SHA256 38-byte `HopAckFrame` ARQ and Ed25519 84-byte `QuarantineNotice` propagation.

## Empirical Results (Linux 7.0.0-44-generic / OpenSSL C)

### Stage 1: Dual-Layer Cipher Microbenchmarks & Attack Mitigation

| Cipher Suite | 1,024 B Seal | Relay Hop Rewrap | 1,024 B Open | 4-Hop `AF_UNIX` (256 B) |
| :--- | :--- | :--- | :--- | :--- |
| `AES_128_CCM` | 9.09 us (107.4 MiB/s) | 6.09 us | 8.34 us (117.1 MiB/s) | 9,769.0 pkt/s (102.37 us) |
| `AES_256_GCM` | 7.44 us (131.2 MiB/s) | 5.99 us | 7.07 us (138.2 MiB/s) | 10,107.0 pkt/s (98.94 us) |
| `CHACHA20_POLY1305` | 7.97 us (122.5 MiB/s) | 6.01 us | 7.74 us (126.2 MiB/s) | 10,171.3 pkt/s (98.32 us) |

- **80% 4-Hop Replay Storm (5,000 frames, 1,024 B)**: Hop-1 `BoundedDedupCache` blocked **4,000/4,000 (100%)** replays before forwarding, cutting mesh CPU time by **67.9%** (`AES_128_CCM`: `237.96 ms -> 76.34 ms`) and **67.0%** (`CHACHA20_POLY1305`: `231.42 ms -> 76.27 ms`).
- **85% Sybil Join Flood (2,000 requests)**: `SybilJoinLimiter` blocked **1,700/1,700 (100%)** forged joins pre-Ed25519, eliminating **85.0%** of OpenSSL Ed25519 calls (`2,000 -> 300`, `45.42 ms -> 39.33 ms`) while preserving `300/300` valid joins.
- **Self-Healing Relay Quarantine (500 packets)**: `RelayTrustTracker` quarantined compromised Relay 4 at packet `#3` and BFS rerouted around the faulty link to achieve **497/500 (99.4%)** delivery in `27.57 ms`.

### Stage 2: Isolated Multi-Hop Daemons & Stochastic Wireless Stress

| Wireless Stress Tier (250 pkts, 4 workers) | No-ARQ PDR | Hop-ARQ PDR | ARQ Retries | Pre-AEAD Replays Suppressed | False-Positive Quarantines |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Mild (2% fade, 2% CSMA coll, 5% ACK loss) | 84.8% (212/250) | **100.0%** (250/250) | 93 | 48 | **0** |
| Moderate (5% fade, 5% CSMA coll, 10% ACK loss) | 59.2% (148/250) | **100.0%** (250/250) | 284 | 111 | **0** |
| Severe (10% fade, 8% CSMA coll, 15% ACK loss) | 34.8% (87/250) | **98.8%** (247/250) | 463 | 173 | **0** |

- **Selector Daemon Baselines (500 packets, 256 B)**: `AF_UNIX_DGRAM` sustained **779.8 fps** (`P50=1,071.8 us`, `P99=1,239.2 us`) with `CHACHA20_POLY1305` (`ARQ=False`) and **375.0 fps** with Hop-Link ARQ (`127.0.0.1` `LOOPBACK_UDP`: **732.2 fps** unacknowledged `AES_256_GCM`, **328.3 fps** `CHACHA20_POLY1305` ARQ).
- **Combined Wireless Fade + Active Attack (300 packets, `LOOPBACK_UDP`)**: Under Gilbert-Elliott fades, 4% CSMA collisions, 8% ACK loss, Relay 4 tampering, 35% socket replay storms, 25% spoofed Hop-ACKs, and 20 forged quarantine notices, the daemon cluster quarantined Relay 4 (`FP=0`), verified 6 signed `QuarantineNotice`s, rejected **20/20** forged notices, blocked **321** spoofed ACKs and **554** pre-AEAD replays, and delivered **297/300 (99.0%)** packets.

### Stage 3: Key-Evolving Epochs, Forward Secrecy & Node Revocation

| Key-Evolution Operation | Mean Latency | P99 Latency | Throughput / Scaling |
| :--- | :--- | :--- | :--- |
| Symmetric HKDF-SHA256 Epoch Step | 8.83 us | 14.99 us | 113,207.9 ops/s |
| X25519 Ephemeral PCS Ratchet (ECDH) | 61.12 us | 73.56 us | 16,360.1 ops/s |
| X25519 PCS Ratchet (with Keygen) | 114.01 us | 139.09 us | 8,771.2 ops/s |
| `GroupRekeyDistributor` (`N=8`..`64`, 1 revoked) | 536.37..3,985.02 us | -- | 61.42..61.86 us/member unwrap |
| `EpochRekeyCodec` (116 B) Sign / Verify | 46.38 us / 112.85 us | -- | -- |

- **FS / PCS / Torsion Security Audit (200 frames/epoch)**: Rejected **14/14** RFC 7748 small-subgroup torsion vectors, blocked **200/200 (100%)** past Epoch 1 frames under Epoch 2 state capture (FS), exposed `200/200` symmetric-only Epoch 3 frames, healed completely after an X25519 PCS ratchet to block **200/200 (100%)** Epoch 4 frames, excluded the revoked node from group envelopes, and dropped **20/20** post-revocation frames pre-AEAD.
- **Live Multi-Epoch Daemon Rotation & Revocation (450 packets, Epochs 1 -> 2 -> 3, ARQ On)**: Across both `AF_UNIX_DGRAM` and `127.0.0.1` `LOOPBACK_UDP` (`AES_256_GCM` & `CHACHA20_POLY1305`), the daemon cluster sustained **100.0% (450/450)** PDR (`318.8--352.4 fps`, `P50=2,236.9--2,634.8 us`, `P99=3,788.1--3,873.9 us`) while rejecting **40/40** forged rekey/revocation notices, blocking **50/50** stale Epoch 1 replays (`STALE_EPOCH_KEY`), and blocking **30/30** post-revocation probes (`REVOKED_NODE`).

## Quick Start
```bash
pytest -v
PYTHONPATH=src python3 benchmarks/benchmark_stage1_mesh.py
PYTHONPATH=src python3 benchmarks/benchmark_stage2_daemon.py
PYTHONPATH=src python3 benchmarks/benchmark_stage3_epochs.py
```

## Documentation
- Protocol specification: [`docs/protocol_architecture.md`](docs/protocol_architecture.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md) and [`paper/paper.tex`](paper/paper.tex)

## Author
**RMNO21** (`tondroraman83@gmail.com`)
