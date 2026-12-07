# `tls13` — Low-RAM Pure-Toit TLS 1.3 Library Handover & Implementation Plan

## 1. Overview, Naming & Non-Goals

* **Project Directories / Package Names / GitHub Repo Names:**
  * `toit-tls13` (`/home/cl/projects/toit-tls13`, package `tls13`, imported as `import tls13`): pure TLS 1.3 transport (shared core + `tls13.ServerSocket`, zero `pkg-http` dependency).
  * `toit-https-server` (`/home/cl/projects/toit-https-server`, package `https-server`, imported as `import https-server`): `pkg-http` integration, HTTPS server API, HTTP interop tests, and ESP32 HTTPS examples.
  * `tls13` passes Toit's `is-valid-toit-identifier` check and avoids colliding with the SDK's built-in `import tls`.
* **Target Environment:** Toit SDK `^2.0.0` (stock Jaguar `v1.73.0+` ESP32 firmware with `CONFIG_MBEDTLS_TLS_CLIENT_ONLY=y`, as well as host Linux/macOS/Windows).
* **Strict Non-Goals:**
  * **No Toit fork and no custom firmware build.** Everything runs on stock firmware primitives.
  * **No private `#primitive.*` calls.** Use only public SDK modules (`crypto`, `crypto.ec`, `crypto.hkdf`, `crypto.hmac`, `crypto.sha`, `crypto.aes`, `crypto.chacha20`, `io`, `net.tcp`, `monitor`).
  * **No `pkg-http` fork.** Plug into unmodified `http.Server.listen` via `net.tcp.ServerSocket` and `net.tcp.Socket`.
  * **No TLS ≤ 1.2, no mTLS client-certificate verification, no Web PKI X.509 chain verification in the server, and no post-quantum KEM (`ML-KEM`).**
* **Memory & Stability Targets on ESP32** (baseline `ESP32-D0WDQ6` measured via `system.process-stats --gc`: `sys_free=117,128 B`, `largest=102,400 B`):
  * **0 bytes** of persistent C-heap SSL record buffers (mbedTLS server would hold ~15–35 KB uncompactable C heap per active socket).
  * **≤ 2 KB** of compactable Toit heap per idle HTTP keep-alive connection (`0 B` of buffered record payload when idle).
  * **≤ 2–3 KB** of transient Toit heap during handshake (achieved by streaming `ClientHello` directly into `Sha384` rather than buffering the whole packet).
  * **Zero heap/fragmentation drift** after forced GC across ≥ 40 connect/request/disconnect cycles (mirroring the architecture and rigor of `toitlang/toit` branch `floitsch/ble-host`).

---

## 2. Cryptographic Profile & December 2026 Constraints

### Algorithms Intentionally Excluded
1. **Do NOT use `P-256` (`secp256r1`) or `X25519` / `Ed25519` on the server:**
   * On Dec 2–5, 2026, Anthropic and OpenAI jointly disclosed AI-discovered mathematical weaknesses in classical internet cryptography (widely linked to classical ECDLP advances against 256-bit curves), accompanied by Dec 2, 2026 NSA/ONCD guidance advising migration away from **elliptic curves other than `P-384` and `P-521`**.
   * On Dec 3, 2026, Google Chrome (v164+, effective **March 15, 2027**) and Microsoft Edge announced full distrust of TLS chains using **ECDSA P-256** CA keys, and Firefox reprioritized **`P-384`** ahead of `X25519` and `P-256`.
2. **Do NOT implement `X25519MLKEM768` (RFC 10024):**
   * ESP-IDF's mbedTLS build lacks `ML-KEM` and `SHA-3`/SHAKE (`# CONFIG_MBEDTLS_SHA3_C is not set` in `toolchains/esp32/sdkconfig`).
   * `ML-KEM-768` key shares add ~2.3 KB of handshake buffers, whereas latest Chrome, Firefox, and Safari cleanly negotiate classical TLS 1.3 `secp384r1` without PQC.
3. **Do NOT use `crypto.rsa` for TLS 1.3 signatures:**
   * Toit's `PRIMITIVE(rsa_sign)` / `PRIMITIVE(rsa_verify)` (`src/primitive_crypto.cc`) hardcodes PKCS#1 v1.5 via `mbedtls_pk_sign`, whereas RFC 8446 §4.4.3 forbids PKCS#1 v1.5 and mandates **RSA-PSS**. ECDSA P-384 works unmodified with zero C++ changes.

### Mandatory Narrow TLS 1.3 Profile
* **Protocol:** TLS 1.3 only (`0x0304`, RFC 8446). Reject TLS ≤ 1.2 `ClientHello`s (no `supported_versions` extension containing `0x0304`) with a fatal `protocol_version` alert (`70`).
* **Key Exchange (`NamedGroup`):** **`secp384r1` (`0x0018`)** only by default. If `ClientHello` lists `0x0018` in `supported_groups` (`0x000a`) without a `0x0018` entry in `key_share` (`0x0033`), send `HelloRetryRequest` requesting `0x0018`; browsers immediately retry with a 97-byte uncompressed `secp384r1` point (`0x04 || X || Y`).
* **Signature Scheme:** **`ecdsa_secp384r1_sha384` (`0x0503`)** with a P-384 ECDSA certificate chain (server sends pre-encoded DER certificates verbatim; zero X.509 parsing on server).
* **Cipher Suite:** **`TLS_AES_256_GCM_SHA384` (`0x1302`)** required by default (uses hardware-accelerated AES + SHA-384 on ESP32 and a single `Sha384` primitive for transcript hash, HKDF, and ECDSA signing). Design `CipherSuite` cleanly as a descriptor object so **`TLS_CHACHA20_POLY1305_SHA256` (`0x1303`)** and **`TLS_AES_128_GCM_SHA256` (`0x1301`)** can be enabled via configuration later using existing `crypto.chacha20` / `crypto.aes` / `Sha256` / `HmacSha256`.

---

## 3. Verified Stock Toit SDK Building Blocks & Measured ESP32 Timings

Measured directly on physical `ESP32-D0WDQ6` (`/dev/ttyUSB0`, stock Jaguar `v1.73.0` `--uart-only`, 3-iteration averages):

| Operation / Metric | Measured on ESP32 | Notes |
| --- | --- | --- |
| Baseline `system.process-stats --gc` | `sys_free=117,128 B`, `largest=102,400 B` | `proc_alloc=544 B` |
| `EcKeyPair.generate --curve="secp384r1"` | **97.0 ms** | (`secp256r1` = 58.3 ms) |
| `EcKey.parse-public` + `compute-shared-secret` (P-384) | **252.3 ms** | Transient mbedTLS `pk_context` freed immediately on primitive return |
| `EcKey.sign-digest --hash=EcKey.SHA-384` (P-384) | **111.7 ms** | Produces standard ASN.1 DER ECDSA signature (~102–104 B) |
| TLS 1.3 `Sha384` + `hkdf` schedule (extract + 6 expands + `.clone`) | **17.7 ms** | Rolling `Sha384` transcript hash |
| `AesGcm` (`AES-256-GCM`) 22.4 KB in 1400 B chunks | **748.3 KB/s** enc / **645.9 KB/s** dec | `29.9 ms` enc / `34.7 ms` dec |

### Exact Verified SDK Idioms & Gotchas

1. **CSPRNG:**
   ```toit
   import crypto
   random-bytes := crypto.random --size=32
   ```
   Backed by `esp_random` on ESP32 (hardware RNG when Wi-Fi/BT RF is active) and `/dev/urandom` on POSIX.

2. **Raw 97-byte TLS 1.3 `secp384r1` `key_share` <-> `crypto.ec` (`EcKey`):**
   `EcKey.public-key.der` returns a 120-byte ASN.1 `SubjectPublicKeyInfo` DER structure whose first 23 bytes are constant for `secp384r1`. Verified on ESP32 (`prefix=true raw_len=97 secret_len=48 match=true`):
   ```toit
   import crypto.ec show EcKey EcKeyPair

   SPKI-P384-PREFIX ::= #[
     0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86,
     0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
     0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
   ]

   // Export server ephemeral point for ServerHello key_share (97 bytes):
   raw-server-point := server-eph.public-key.der[23..]

   // Import peer's 97-byte ClientHello key_share (0x04 || X || Y):
   if peer-key-exchange.size != 97 or peer-key-exchange[0] != 0x04:
     throw "ILLEGAL_PARAMETER"
   peer-pub := EcKey.parse-public (SPKI-P384-PREFIX + peer-key-exchange)
   shared-secret := server-eph.compute-shared-secret peer-pub
   ```
   `compute-shared-secret` calls `mbedtls_ecp_check_pubkey` inside `pkparse` / `ecp_mul`, validating on-curve and non-infinity points in C.

3. **TLS 1.3 `CertificateVerify` Signing Input (RFC 8446 §4.4.3):**
   ```toit
   h := Sha384
   64.repeat: h.add #[0x20]
   h.add "TLS 1.3, server CertificateVerify"
   h.add #[0x00]
   h.add transcript-hash  // 48 bytes from cloned Sha384
   sig := server-cert-key.sign-digest h.get --hash=EcKey.SHA-384
   ```

4. **RFC 8446 §7.1 `HKDF-Expand-Label`:**
   ```toit
   import crypto.hkdf show hkdf-extract hkdf-expand
   import crypto.hmac show HmacSha384
   import io show BIG-ENDIAN

   hkdf-expand-label secret/ByteArray label/string context/ByteArray length/int -> ByteArray:
     full-label := "tls13 " + label
     info := ByteArray (2 + 1 + full-label.size + 1 + context.size)
     BIG-ENDIAN.put-uint16 info 0 length
     info[2] = full-label.size
     info.replace 3 full-label.to-byte-array
     c-offset := 3 + full-label.size
     info[c-offset] = context.size
     info.replace (c-offset + 1) context
     return hkdf-expand --prk=secret --info=info --size=length: HmacSha384 it
   ```
   Note: `hkdf-extract --ikm=ikm --salt=salt: HmacSha384 it` uses `ByteArray 48` (all zeros) when `salt` is `null` or `#[ ]`, matching RFC 8446 §7.1.

5. **CRITICAL `AesGcm` (`Aead_.add`) Buffer Mutation Gotcha (`lib/crypto/aes.toit` lines 308–321):**
   `Aead_.add data` **consumes and retains `data` as its internal ping-pong output buffer (`buffer_ = data`)**. Never pass a shared/caller-owned `ByteArray` directly to `encryptor.add` or `decryptor.add`! Copy each slice into a fresh disposable `ByteArray` chunk before calling `.add` (just as `lib/tls/session.toit`'s `SymmetricSession_` does on line 978).

6. **Fixed-Time MAC Comparison:**
   Implement `constant-time-equals a/ByteArray b/ByteArray -> bool` in Toit (looping over all `a.size` bytes accumulating `diff |= a[i] ^ b[i]` after checking `a.size == b.size`) for comparing `Finished.verify_data` and PSK `binder`s.

---

## 4. Package Layout & Shared Server/Client Architecture

Structure the package so **~65–70% of the code is shared** between the HTTPS server and a future/Phase-2 pinned-key TLS 1.3 client:

```
/home/cl/projects/toit-tls13/
├── PLAN.md
├── LICENSE
├── package.yaml                 # environment: sdk: ^2.0.0 (zero external dependencies)
├── src/
│   ├── tls13.toit               # Public API exports
│   ├── alert.toit               # RFC 8446 alert codes & TlsAlertException
│   ├── certificate.toit         # CertificateChain & PEM/DER loader
│   ├── cipher_suite.toit        # CipherSuite descriptors (0x1302 default; 0x1301/0x1303 ready)
│   ├── constant_time.toit       # constant-time-equals
│   ├── key_schedule.toit        # Role-agnostic TLS 1.3 key schedule + HRR message_hash
│   ├── record.toit              # Role-agnostic TLS 1.3 AEAD record reader/writer
│   ├── handshake_codec.toit     # Streaming ClientHello reader, extensions, SPKI helpers
│   ├── ticket.toit              # Stateless AES-256-GCM NewSessionTicket encoder/decoder
│   ├── socket.toit              # tls13.Socket implements net.tcp.Socket
│   └── server.toit              # ServerConfig, ServerSocket implements net.tcp.ServerSocket
└── tests/
    ├── key_schedule_test.toit   # RFC 8448 §3/§4/§5 test vectors
    ├── record_test.toit         # Fragmentation, coalescing, padding, bad-tag rejection
    └── handshake_pipe_test.toit # Full in-memory 1-RTT, HRR 2-RTT, and PSK resumption tests

/home/cl/projects/toit-https-server/
├── LICENSE
├── package.yaml                 # depends on pkg-http ^2.16.0 and toit-tls13
├── src/
│   ├── https_server.toit        # Public API exports
│   └── server.toit              # https_server.Server wrapping pkg-http + tls13.ServerSocket
├── tests/
│   └── http_interop_test.toit   # Host pkg-http + openssl s_client + curl interop tests
└── examples/
    ├── https_server.toit        # Minimal https_server.Server example
    └── esp32_heap_soak.toit     # SoftAP + 40-cycle ESP32 memory & fragmentation check
```

### Shared Layer Responsibilities
* **`key_schedule.toit` (100% shared):**
  * Holds `Sha384` (or suite hash) transcript state; uses `.clone` whenever computing an intermediate digest without consuming the running transcript.
  * Implements RFC 8446 §4.4.1 `HelloRetryRequest` transcript replacement: on HRR, replace running hash with `message_hash = #[254, 0, 0, hash_len] + Hash(ClientHello1)`, then add `HelloRetryRequest` and `ClientHello2`.
  * Derives `early_secret`, `binder_key`, `handshake_secret`, `client_handshake_traffic_secret`, `server_handshake_traffic_secret`, `master_secret`, `client_application_traffic_secret_0`, `server_application_traffic_secret_0`, `resumption_master_secret`, plus `key` (32 B) and `iv` (12 B) via `"key"` / `"iv"` labels, and `finished_key` via `"finished"`.
  * Supports TLS 1.3 `KeyUpdate` (RFC 8446 §7.2, `"traffic upd"`) for long-lived connections.
* **`record.toit` (100% shared):**
  * **Writer:** Chunks outgoing plaintext into ≤ 2048–2800 byte TLS records (smaller if peer advertised `record_size_limit`), builds 5-byte outer header `[type_23, 3, 3, ct_len_hi, ct_len_lo]`, builds per-record nonce `iv ^ uint64_be(seq++)`, calls `AesGcm.encryptor key nonce`, passes `[outer_header]` as AAD, encrypts plaintext + 1-byte inner content type (`22` handshake / `23` app data / `21` alert) in ≤ 512 B chunks with `yield` between chunks, appends 16-byte tag, and writes to underlying `io.Writer`. (During initial plaintext handshake messages `ClientHello`, `HelloRetryRequest`, `ServerHello`, writes record type `22` unencrypted).
  * **Reader:** Reads 5-byte record header. If unencrypted `CHANGE_CIPHER_SPEC` (`20`) is seen during handshake (before encrypted `Finished`), validates `len == 1` and byte `== 1` and ignores it (RFC 8446 Appendix D.4). If encrypted (`23`): checks `len <= (1 << 14) + 256` (RFC 8446 §5.2), computes `nonce = iv ^ uint64_be(seq++)`, starts `AesGcm.decryptor key nonce` with 5-byte record header as AAD, decrypts incoming network chunks (up to MTU / available buffer) into a temporary `List` of decrypted `ByteArray` slices, reads 16-byte tag, calls `decryptor.verify tag` **before returning any decrypted byte**, strips trailing `0x00` padding bytes from the last slice to extract the 1-byte inner content type (`23` app data, `22` handshake, `21` alert), handles alerts (`close_notify` `0` -> clean EOF `null`; fatal -> close & throw), and yields slices sequentially with **0 bytes retained once consumed**.
* **`socket.toit` (100% shared):**
  * `class Socket extends Object with io.CloseableInMixin io.CloseableOutMixin implements tcp.Socket`: delegates `local-address`, `peer-address`, `no-delay`, `mtu`, `close` to the underlying `tcp.Socket`, wraps `.in`/`.out` on the TLS 1.3 `RecordLayer_`, and runs `handshake` lazily on first read/write if not already completed.
  * Note: ensure `close` sends `close_notify` best-effort when encrypted, closes underlying socket in `critical-do`, and clears key material references so GC reclaims everything.

### Proposed Public API & `pkg-http` Usage

```toit
// Proposed public surface in src/tls13.toit
class CertificateChain:
  /// Ordered list of DER-encoded X.509 certificates (leaf first, intermediates after).
  certificates/List  // List<ByteArray>
  private-key/EcKey  // Parsed P-384 private key (from DER or PEM via EcKey.parse-private)
  constructor --.certificates --.private-key
  constructor.from-pem --pem-chain/string --private-key/io.Data --password/string=""

class ServerConfig:
  certificate/CertificateChain
  alpn-protocols/List          // Default: ["http/1.1"]
  handshake-timeout/Duration   // Default: Duration --s=10
  enable-resumption/bool       // Default: true (stateless AES-256-GCM tickets)
  ticket-lifetime/Duration     // Default: Duration --h=12
  ephemeral-key-ttl/Duration?  // Optional (e.g. Duration --s=30) to amortize 97 ms P-384 keygen
  max-concurrent-handshakes/int // Default: 1 (bounds transient C bignum scratch RAM)

class ServerSocket implements tcp.ServerSocket:
  constructor tcp-server-socket/tcp.ServerSocket config/ServerConfig
  accept -> Socket?   // Performs or defers handshake; catches handshake failures cleanly if desired
  local-address -> net.SocketAddress
  close -> none
```

**Integration with unmodified `pkg-http`:**
```toit
import http
import net
import tls13

main:
  network := net.open
  tcp-server := network.tcp-listen 443
  tls-server := tls13.ServerSocket tcp-server (tls13.ServerConfig --certificate=cert-chain)
  server := http.Server --max-tasks=2
  server.listen tls-server:: | request/http.Request writer/http.ResponseWriter |
    writer.headers.set "Content-Type" "text/plain"
    writer.write "Hello over low-RAM TLS 1.3!"
    writer.close
```
*(Important note on `ServerSocket.accept`: in `http.Server.listen` ([pkg-http server.toit](file:///home/cl/projects/jaguar/.packages/github.com/toitlang/pkg-http/2.7.2/src/server.toit#L94)), `accept` runs inside the accept loop before spawning a handler task. Keep `accept` lightweight by performing the TLS 1.3 handshake lazily on the first `in.read`/`out.write` inside `Socket` — just like `tls.Socket.server` does — so a stalled TCP client cannot block `accept` for other clients!)*

---

## 5. Mandatory Browser Compatibility Details & Pitfalls

1. **Streaming `ClientHello` Parser (`handshake_codec.toit`):**
   * Modern browsers (Chrome/Firefox/Safari) send 1,500–2,200 byte `ClientHello` packets containing ~1,216 B `X25519MLKEM768` key shares, GREASE values (`0x?a?a`), and padding extensions.
   * Wrap the `io.Reader` in a `HashingReader` that feeds every handshake byte directly into `Sha384` as it is read.
   * Parse lengths step-by-step and **skip** (`reader.skip`) unchosen key shares and unknown extensions rather than allocating the whole `ClientHello` in a `ByteArray`.
   * Extract only:
     * `legacy_version` (`0x0303`)
     * `legacy_session_id` (0–32 B, stored to echo back)
     * `cipher_suites` (check `0x1302` present)
     * Extensions: `supported_versions` (`0x002b`, check `0x0304`), `supported_groups` (`0x000a`, check `0x0018`), `signature_algorithms` (`0x000d`, check `0x0503`), `key_share` (`0x0033`, grab the 97-byte `0x0018` entry if present), `application_layer_protocol_negotiation` (`0x0010`), `record_size_limit` (`0x001c`), `psk_key_exchange_modes` (`0x002d`, check `0x01`), and `pre_shared_key` (`0x0029`, **must be the very last extension per RFC 8446 §4.2.11**; note the binder offset so `Sha384` can clone the truncated transcript hash right before the binders list!).

2. **Middlebox Compatibility Mode (RFC 8446 Appendix D.4):**
   * Echo the client's `legacy_session_id` verbatim in both `HelloRetryRequest` and `ServerHello`.
   * Immediately after writing `HelloRetryRequest` (or `ServerHello` when no HRR was sent), write one dummy unencrypted `ChangeCipherSpec` record: `#[20, 3, 3, 0, 1, 1]`.
   * Silently ignore incoming unencrypted `ChangeCipherSpec` (`20`) records received between `ClientHello` and the client's encrypted `Finished`.

3. **`HelloRetryRequest` Special `Random` (RFC 8446 §4.1.3):**
   ```toit
   HRR-RANDOM ::= #[
     0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
     0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
     0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
     0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
   ]
   ```
   Remember: if a client omits `secp384r1` in `supported_groups` altogether, abort with `handshake_failure` (`40`). If it includes `secp384r1` in `supported_groups` without a `secp384r1` `key_share`, send HRR (`selected_group = 0x0018`, `supported_versions = 0x0304`, `cipher_suite = 0x1302`), fold `ClientHello1` into `message_hash`, and parse `ClientHello2` (checking that `ClientHello2` now contains the 97-byte `0x0018` `key_share` and matching `cipher_suite`/`legacy_session_id`).

4. **NEVER Send Unsolicited `EncryptedExtensions` (RFC 8446 §4.2):**
   * **`ALPN` (`0x0010`):** Only send `"http/1.1"` if the client sent ALPN containing `"http/1.1"`. **Never** select `"h2"` when serving `pkg-http` HTTP/1.1.
   * **`record_size_limit` (`0x001c`, RFC 8449):** Firefox sends `0x001c` (reply with `2048` or `4096`), whereas Chrome/BoringSSL and Safari **do not** send `0x001c`. Only include `0x001c` in `EncryptedExtensions` if the client offered it — sending it unsolicited causes Chrome and Safari to abort with `unsupported_extension` (`110`).
   * **SNI (`0x0000`):** Send empty `server_name` extension in `EncryptedExtensions` only if the client sent SNI (optional per RFC 6066/8446, safest to echo empty `00 00 00 00` when SNI was present or omit).

5. **Stateless Session Resumption (`NewSessionTicket`, `psk_dhe_ke`):**
   * Browsers offer `psk_key_exchange_modes` containing **`psk_dhe_ke` (`0x01`)** (they reject/do not offer `psk_ke` `0x00`).
   * Right after sending `Finished`, send 1 encrypted `NewSessionTicket` (`handshake type = 4`, `ticket_lifetime = 43200`, `ticket_age_add`, `ticket_nonce`, encrypted `ticket`, `extensions = #[0, 0]`).
   * Encrypt `[issued_at_ms, cipher_suite_id, resumption_psk (48 B)]` inside `ticket` using `AesGcm` with a random 32-byte key generated once per `ServerConfig` at boot. **Zero server-side session table RAM.**
   * On resumption: validate ticket AEAD tag + expiration, verify the client's `pre_shared_key` binder using `binder_key` and truncated `ClientHello` transcript hash (`constant-time-equals`), still perform `secp384r1` ECDHE (`psk_dhe_ke`), and skip `Certificate` + `CertificateVerify` (saving ~112 ms CPU + certificate wire bytes). If combined with an optional 30 s `ephemeral-key-ttl`, resumed handshakes drop to ~270 ms (`ecdh384 + hkdf384`) or ~252 ms + zero HRR!

6. **Concurrency, Timeouts & Cancellation Safety (`floitsch/ble-host` rules):**
   * Wrap the entire handshake inside `with-timeout config.handshake-timeout: ...`.
   * Guard the P-384 `keygen`/`ecdh`/`sign` steps with a `monitor.Semaphore --count=config.max-concurrent-handshakes` (`1` by default) so concurrent connections cannot stack transient C bignum scratch allocations. Always release the semaphore in `finally` under `critical-do --no-respect-deadline`.
   * On any decryption/protocol exception in `RecordReader` or `Handshake`, close the underlying socket immediately and rethrow so attackers get no oracle retries.

---

## 6. Step-by-Step Implementation & Verification Milestones

### Milestone 1: Package Skeleton, Key Schedule & Record Layer
1. Create `package.yaml` (`environment: sdk: ^2.0.0`, no external dependencies initially, or `http: ^2.7.2` in dev/examples), `src/constant_time.toit`, `src/cipher_suite.toit`, `src/key_schedule.toit`, `src/record.toit`.
2. Write `tests/key_schedule_test.toit` testing `HKDF-Expand-Label` and key-schedule derivations against **RFC 8448 §3** (and/or §4 HRR) test vectors.
3. Write `tests/record_test.toit` using an in-memory duplex `io.CloseableReader`/`io.CloseableWriter` pipe covering:
   * Fragmented incoming TLS records across odd TCP read boundaries (1-byte, 7-byte, 500-byte reads).
   * Multi-record writes (> 2800 B), inner padding stripping, `close_notify` EOF, and fatal exception on 1-bit flipped ciphertext or tag.

### Milestone 2: Server Handshake State Machine & `Socket`/`ServerSocket`
1. Implement `src/handshake_codec.toit`, `src/server.toit`, `src/socket.toit`, `src/tls13.toit`.
2. Write `tests/handshake_pipe_test.toit` verifying both:
   * Direct 1-RTT handshake (`ClientHello` includes `secp384r1` `key_share`).
   * 2-RTT `HelloRetryRequest` handshake (`ClientHello1` sends dummy `x25519` share + `supported_groups=[x25519, secp384r1]`, server sends HRR + CCS, client retries with `secp384r1` `key_share` in `ClientHello2`).
   * Rejection of TLS 1.2 `ClientHello` and invalid `Finished` MAC.

### Milestone 3: Host Interop with OpenSSL, `curl`, and `pkg-http`
1. Generate a test P-384 self-signed cert (`openssl ecparam -name secp384r1 -genkey` + `openssl req -x509 -sha384`).
2. Run `examples/https_server.toit` (`http.Server.listen` + `tls13.ServerSocket`) on host and verify:
   * `openssl s_client -connect 127.0.0.1:<port> -tls1_3` (default groups — exercises `HelloRetryRequest`!)
   * `openssl s_client -connect 127.0.0.1:<port> -tls1_3 -groups secp384r1` (direct 1-RTT!)
   * `curl --tlsv1.3 --http1.1 -k https://127.0.0.1:<port>/` including a 32 KB `POST` upload (exercises >16 KB incoming TLS records) and HTTP keep-alive multiple requests on one TCP connection.

### Milestone 4: Stateless Resumption (`NewSessionTicket`) & Optional Pinned Client
1. Implement `src/ticket.toit` and integrate `NewSessionTicket` + `pre_shared_key` (`psk_dhe_ke`) into `server.toit`.
2. Verify resumption with `openssl s_client -tls1_3 -sess_out /tmp/sess.pem` followed by `-sess_in /tmp/sess.pem` (asserting `Reused, TLSv1.3` and absence of `Certificate` message on the second connection).
3. Implement `src/client.toit` (pinned-SPKI `secp384r1` TLS 1.3 client) reusing `record.toit`, `key_schedule.toit`, `handshake_codec.toit`, and `socket.toit`, and test client-to-server over in-memory pipe + localhost TCP.

### Milestone 5: Physical ESP32 Heap, Stability & Browser Validation
1. Flash ESP32 via Jaguar (e.g. `jag flash --uart-only` + `jag monitor --proxy` if USB-tethered, taking care not to alter host network interfaces) and run `examples/esp32_heap_soak.toit`:
   * Drive ≥ 40 full HTTPS request cycles (both 1-RTT/HRR and PSK-resumed) from host `curl` / Python `ssl` against the ESP32.
   * Print `system.process-stats --gc` after each cycle and verify `sys_free` and `largest` stabilize to the exact byte with **zero C-heap or Toit-heap leak**.
2. Open the ESP32 HTTPS server in latest **Chrome**, **Firefox**, and **Safari** on LAN Wi-Fi and confirm all three complete the handshake (observing Firefox's `record_size_limit` negotiation and Chrome/Safari's clean `HelloRetryRequest` -> `secp384r1` path).
