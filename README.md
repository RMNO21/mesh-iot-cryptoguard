# 🛡️ Mesh-IoT-CryptoGuard: Dual-Layer Authenticated Routing, Sybil Admission Control & Self-Healing Defense

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Tests: 8 Passing](https://img.shields.io/badge/Tests-8_Passing-success.svg)](tests/)

**Mesh-IoT-CryptoGuard** implements and benchmarks a dual-layer Red/Blue cryptographic defense for multi-hop IoT mesh networks, preventing sinkhole hop-count tampering, TTL-reset loops, intermediate relay eavesdropping, multi-hop replay storms, and Ed25519 Sybil join floods.

```mermaid
flowchart LR
    A[Rogue Relay / Sybil Flood<br/>Hop Spoof + 80% Replay] --> B[Hop-Link HMAC-SHA256<br/>X25519 + HKDF Pairwise Key]
    B --> C[O&#40;1&#41; Bounded Dedup Cache<br/>Hop-1 Pre-AEAD Drop]
    C --> D[E2E AEAD + Quarantine<br/>AES-CCM / AES-GCM / ChaCha20]
```

## 🏗️ Architecture

- **Adversarial Mesh Simulator (`src/mesh_iot_cryptoguard/red_engine/`)**:
  - `MeshTopologySimulator` & `MeshAdversaryEngine`: Constructs multi-path virtual mesh graphs and isolated `AF_UNIX` `SOCK_DGRAM` multi-hop chains; injects sinkhole `hop_count`/TTL spoofing, rogue-relay ciphertext mutations with valid Hop-Link MACs, 80% multi-hop replay storms, and 85% Sybil join floods.
- **Stateful Mesh Defense (`src/mesh_iot_cryptoguard/blue_engine/`)**:
  - `MeshIdentityManager` & `DualLayerMeshCodec`: Ed25519 (RFC 8032) node identities, X25519 (RFC 7748) pairwise link keys via HKDF-SHA256 (RFC 5869), immutable 22-byte E2E AAD framing (`AES_128_CCM`, `AES_256_GCM`, `CHACHA20_POLY1305`), and 16-byte Hop-Link `HMAC-SHA256` authentication.
  - `BoundedDedupCache`, `SybilJoinLimiter`, `RelayTrustTracker` & `MeshDefenseNode`: Hop-1 $O(1)$ loop/replay suppression pre-AEAD, stateless HMAC cookie admission before Ed25519 verification, and thresholded relay quarantine with shortest-path BFS rerouting.

## 📊 Empirical Stage 1 Results (Linux 7.0.0-44-generic / OpenSSL C)

| Cipher Suite | 1,024 B Seal | Relay Hop Rewrap | 1,024 B Open | 4-Hop `AF_UNIX` (256 B) |
| :--- | :--- | :--- | :--- | :--- |
| `AES_128_CCM` | 9.09 µs (107.4 MiB/s) | 6.09 µs | 8.34 µs (117.1 MiB/s) | 9,769.0 pkt/s (102.37 µs) |
| `AES_256_GCM` | 7.44 µs (131.2 MiB/s) | 5.99 µs | 7.07 µs (138.2 MiB/s) | 10,107.0 pkt/s (98.94 µs) |
| `CHACHA20_POLY1305` | 7.97 µs (122.5 MiB/s) | 6.01 µs | 7.74 µs (126.2 MiB/s) | 10,171.3 pkt/s (98.32 µs) |

- **80% 4-Hop Replay Storm (5,000 frames, 1,024 B)**: Hop-1 `BoundedDedupCache` blocked **4,000/4,000 (100%)** replays before forwarding, cutting mesh CPU time by **67.9%** (`AES_128_CCM`: `237.96 ms -> 76.34 ms`) and **67.0%** (`CHACHA20_POLY1305`: `231.42 ms -> 76.27 ms`).
- **85% Sybil Join Flood (2,000 requests)**: `SybilJoinLimiter` blocked **1,700/1,700 (100%)** forged joins pre-Ed25519, eliminating **85.0%** of OpenSSL Ed25519 calls (`2,000 -> 300`, `45.42 ms -> 39.33 ms`) while preserving `300/300` valid joins.
- **Self-Healing Relay Quarantine (500 packets)**: `RelayTrustTracker` quarantined compromised Relay 4 at packet `#3` and BFS rerouted around the faulty link to achieve **497/500 (99.4%)** delivery in `27.57 ms`.

## 🚀 Quick Start
```bash
pytest -v
PYTHONPATH=src python3 benchmarks/benchmark_stage1_mesh.py
```

## 📄 Documentation
- Protocol specification: [`docs/protocol_architecture.md`](docs/protocol_architecture.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md) and [`paper/paper.tex`](paper/paper.tex)

## 👤 Author
**RMNO21** (`tondroraman83@gmail.com`)
