# `tls13`

Low-RAM pure-Toit TLS 1.3 (`RFC 8446`) transport library for ESP32 and host targets,
with a TLS 1.2 (`RFC 5246`) fallback for clients.

## Features

- **Zero C-heap SSL record buffers:** Streams handshakes in bounded memory, encrypts AEAD records in 512-byte chunks, and decrypts received data without copying it (the plaintext reuses the buffers of already decrypted ciphertext), with deterministic cleanup and a single reusable per-connection wire buffer.
- **Drop-in `net.tcp` interfaces:** `tls13.ServerSocket` implements `net.tcp.ServerSocket` and `tls13.Socket` implements `net.tcp.Socket` (including `tls13.Socket.client` for client connections).
- **Write coalescing and `socket.out.flush`:** By default (`no-delay` is `true`) each write is sent immediately. When `no-delay = false`, outgoing writes are corked up to 1024 bytes before encrypting a TLS record to avoid header fragmentation. Corked bytes are drained when the buffer fills, on `socket.out.flush` (or `socket.flush`), when `no-delay = true` is set, or on close. Because nothing flushes corked bytes on a timer, call `socket.out.flush` after the last write of a message.
- **Server cryptographic profile (`ServerConfig`):**
  - Protocol: TLS 1.3 (`0x0304`) only.
  - Key exchange: `secp384r1` (`P-384`) with automatic `HelloRetryRequest` when clients omit `secp384r1` from their initial `key_share`.
  - Cipher suites: `TLS_AES_256_GCM_SHA384` (`0x1302`) by default, with opt-in `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) and `TLS_AES_128_GCM_SHA256` (`0x1301`).
  - Certificates: ECDSA `secp384r1` (`ecdsa_secp384r1_sha384`) or `secp521r1` (`ecdsa_secp521r1_sha512`).
  - Handshake admission control: `--max-pending-handshakes` (default `4`) bounds simultaneously in-progress server handshakes; if more start, the oldest one that hasn't received its `ClientHello` yet is closed, so silent connections can't lock out other clients. If there is none, the new connection is closed immediately without blocking `accept` or allocating handshake state. `--max-concurrent-handshakes` (default `1`) bounds concurrent ECDH/signing operations.
- **Client Web PKI profile (`tls13.Socket.client` & `ClientConfig`):**
  - ECDHE groups: `secp256r1`, `secp384r1`, and `secp521r1` (automatic `HelloRetryRequest`).
  - Pure-Toit X.509 v3 chain, validity, constraints, and RFC 6125 SAN verification (including IPv4/IPv6 literals and trailing-dot/case-insensitive DNS names) with curated `WEB-PKI-TRUST-ANCHORS` (~10 KB) or 32-byte SPKI SHA-256 pinning (`--spki-pins`).
  - Certificates with a `NameConstraints` extension are rejected, even if it is not critical, as the constraints are not implemented. This mostly concerns private and enterprise CAs.
  - **SPKI pinning semantics:** Passing `--spki-pins` *without* `--trust-roots` defaults `trust-roots` to `[]` (**pins-only** mode): the leaf or a validly signed CA certificate in the chain must match a pin, and no Web PKI anchor is required. Pass `--trust-roots=tls13.WEB-PKI-TRUST-ANCHORS` (or custom anchors) together with `--spki-pins` to require both an anchored chain and a pin match.
  - Signatures: ECDSA `P-256`/`P-384`/`P-521`, RSA PKCS#1 v1.5 (CA chains via `crypto.rsa`), and RSA-PSS (`0x0804`/`0x0805`/`0x0806`) accelerated via the Toit SDK `bignum.mod-exp` (mbedTLS MPI) primitive (public exponent bounded to `<= 2^17 + 1`).
  - Stateless `ClientSessionTicket` resumption (`psk_dhe_ke`).
  - Client certificates (mutual TLS) with `ClientConfig --client-certificate`: ECDSA `P-256`/`P-384`/`P-521` and RSA 2048 to 4096 bits, in TLS 1.3 and TLS 1.2. RSA keys sign with RSA-PSS in TLS 1.3, and with PKCS#1 v1.5 or RSA-PSS (whichever the server accepts) in TLS 1.2. RSA-PSS signing runs in Toit on the SDK's `bignum` primitive, with base and exponent blinding and a check of every signature, like mbedTLS. If the server accepts none of the key's signature schemes, the client sends no certificate.
- **TLS 1.2 client fallback (`Tls12Config`, enabled by default):** Clients offer TLS 1.3 and TLS 1.2 in the same `ClientHello`, so servers that only speak TLS 1.2 (many MQTT brokers, older HTTPS servers) work too. TLS 1.3 is always preferred, and the RFC 8446 downgrade sentinel is checked, so a TLS 1.3 server can't be downgraded.
  - Key exchange: ECDHE (`secp256r1`, `secp384r1`, `secp521r1`) with ECDSA or RSA certificates. No static RSA key exchange, no finite-field DHE.
  - Cipher suites: `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_128_GCM_SHA256`, `..._AES_256_GCM_SHA384`, and `..._CHACHA20_POLY1305_SHA256`. No CBC, RC4, or NULL ciphers.
  - `ServerKeyExchange` signatures: ECDSA, RSA-PSS, and RSA PKCS#1 v1.5 (SHA-256/384/512).
  - Extended master secret (RFC 7627) when the server supports it (`--require-extended-master-secret` to insist), secure renegotiation indication (RFC 5746); renegotiation itself is refused and `HelloRequest` is ignored.
  - Same certificate validation, `record_size_limit`/`max_fragment_length`, and ALPN as TLS 1.3. Client certificates as in TLS 1.3; the signature uses the hash of the cipher suite if the server accepts it, and otherwise another hash of the offered cipher suites (SHA-256 and SHA-384 by default). No session resumption.
  - `Socket.protocol-version` and `Socket.tls12-cipher-suite` report what was negotiated.
  - `ClientConfig --no-tls12` restricts a client to TLS 1.3 and lets the compiler drop the TLS 1.2 code (about 12.7 KB of a 32-bit image).
- **Stateless server session resumption:** AES-256-GCM `NewSessionTicket` (`psk_dhe_ke`) bound to SNI and ALPN with zero per-session server RAM.
- **Browser & peer compatibility:** Middlebox `ChangeCipherSpec`, streaming skip of `X25519MLKEM768`/GREASE shares, solicited-only `EncryptedExtensions`, `ALPN`, RFC 8449 `record_size_limit`, and RFC 6066 `max_fragment_length` (automatically offered by clients when `record-size-limit` is in `512..4096` and `offer-max-fragment-length = true`, so OpenSSL and other peers that ignore `record_size_limit` still cap inbound record sizes; `record_size_limit` takes precedence if both are echoed).
- **Non-blocking shutdown & KeyUpdate:** `close`, `out.close`, and fatal alerts bound writes with `ALERT-WRITE-TIMEOUT` (2 s) so a stalled peer cannot hang teardown. The keys of both directions are updated after 2^24 records (for received records by asking the peer together with the next write). Peer `KeyUpdate(update_requested)` replies are deferred until the next outgoing application record instead of blocking the reader task on the write mutex.

## Memory Bounds

- **Outbound records:** One reusable wire buffer per connection. It grows with the largest record sent since the handshake, up to `5 + max_plaintext + 1 + 16` bytes (~2.1 KB at the default `2048`-byte limit).
- **Inbound records:** Bounded to `record-size-limit` (default `2048` bytes) when the peer honours RFC 8449 `record_size_limit` or RFC 6066 `max_fragment_length`. If a peer ignores both extensions, a single inbound TLS 1.3 record can buffer up to the RFC 8446 maximum of `16384` bytes of plaintext (ciphertext up to `16640` bytes) until its AEAD tag is verified.
- **Certificate chains (client):** The peer's `Certificate` handshake message is buffered up to `ClientConfig.max-certificate-chain-size` (default `16384` bytes), parsed lazily during chain verification, and released before the server's signature is verified.
- **Pending server handshakes:** Bounded by `ServerConfig.max-pending-handshakes` (default `4`) and `handshake-timeout` (default `10 s`).

## Usage

Client (TLS 1.3, falling back to TLS 1.2):

```toit
import net
import tls13

main:
  network := net.open
  raw := network.tcp-connect "broker.hivemq.com" 8883
  socket := tls13.Socket.client raw --server-name="broker.hivemq.com"
  socket.handshake
  print socket.protocol-version == tls13.TLS-VERSION-12  // true: this broker only speaks TLS 1.2.
```

Client with a certificate (mutual TLS):

```toit
  certificate := tls13.ClientCertificate.from-pem --pem-chain=CERT-PEM --private-key=KEY-PEM
  config := tls13.ClientConfig --client-certificate=certificate
  socket := tls13.Socket.client raw --server-name="example.com" --config=config
```

Server:

```toit
import tls13

main:
  chain := tls13.CertificateChain.from-pem --pem-chain=CERT-PEM --private-key=KEY-PEM
  config := tls13.ServerConfig
      --certificate=chain
      --max-pending-handshakes=4
  tls-server := tls13.ServerSocket tcp-server config
```
