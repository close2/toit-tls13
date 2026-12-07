# `tls13`

Low-RAM pure-Toit TLS 1.3 (`RFC 8446`) transport library for ESP32 and host targets.

## Features

- **Zero C-heap SSL record buffers:** Streams handshakes in O(1)/bounded memory and encrypts/decrypts AEAD records in small chunks with deterministic cleanup.
- **Drop-in `net.tcp` interfaces:** `tls13.ServerSocket` implements `net.tcp.ServerSocket` and `tls13.Socket` implements `net.tcp.Socket` (including `tls13.Socket.client` for client connections).
- **Server cryptographic profile:**
  - Protocol: TLS 1.3 (`0x0304`) only.
  - Key exchange: `secp384r1` (`P-384`) with automatic `HelloRetryRequest` when clients omit `secp384r1` from their initial `key_share`.
  - Cipher suites: `TLS_AES_256_GCM_SHA384` (`0x1302`) by default, with opt-in `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) and `TLS_AES_128_GCM_SHA256` (`0x1301`).
  - Certificates: ECDSA `secp384r1` (`ecdsa_secp384r1_sha384`) or `secp521r1` (`ecdsa_secp521r1_sha512`).
- **Client Web PKI profile (`tls13.Socket.client` & `ClientConfig`):**
  - ECDHE groups: `secp256r1`, `secp384r1`, and `secp521r1` (automatic `HelloRetryRequest`).
  - Pure-Toit X.509 v3 chain, validity, constraints, and RFC 6125 SAN verification with curated `WEB-PKI-TRUST-ANCHORS` (~10 KB) or SPKI SHA-256 pinning (`--spki-pins`).
  - Signatures: ECDSA `P-256`/`P-384`/`P-521`, RSA PKCS#1 v1.5 (CA chains), and pure-Toit Montgomery RSA-PSS (`0x0804`/`0x0805`/`0x0806`).
  - Stateless `ClientSessionTicket` resumption (`psk_dhe_ke`).
- **Stateless server session resumption:** AES-256-GCM `NewSessionTicket` (`psk_dhe_ke`) with zero per-session server RAM.
- **Browser compatibility:** Middlebox `ChangeCipherSpec`, streaming skip of `X25519MLKEM768`/GREASE shares, solicited-only `EncryptedExtensions`, `ALPN`, and RFC 8449 `record_size_limit`.

## Usage

```toit
import tls13

main:
  chain := tls13.CertificateChain.from-pem --pem-chain=CERT-PEM --private-key=KEY-PEM
  config := tls13.ServerConfig --certificate=chain
  tls-server := tls13.ServerSocket tcp-server config
```
