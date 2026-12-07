// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.aes
import io
import io show BIG-ENDIAN

import .cipher-suite
import .handshake-codec

/**
Opened stateless session ticket payload returned by $TicketSealer.open.
*/
class OpenedTicket:
  cipher-suite-id/int
  issued-at-ms/int
  resumption-psk/ByteArray

  constructor --.cipher-suite-id --.issued-at-ms --.resumption-psk:

/**
Stateless AES-256-GCM encoder/decoder for TLS 1.3 `NewSessionTicket` values.

Zero per-session server state is stored in RAM; tickets are sealed with a
32-byte key generated once per server configuration or supplied explicitly.
*/
class TicketSealer:
  static TICKET-VERSION_ ::= 1
  static NONCE-SIZE_ ::= aes.AesGcm.IV-SIZE
  static TAG-SIZE_ ::= aes.AesGcm.TAG-SIZE
  static HEADER-SIZE_ ::= 1 + 2 + 8 + 1  // version + suite_id + issued_at_ms + psk_len

  key_/ByteArray
  use-monotonic_/bool

  constructor key/ByteArray?=null:
    if key:
      if key.size != 32: throw "INVALID_ARGUMENT: ticket-key must be 32 bytes"
      key_ = key.copy
      use-monotonic_ = false
    else:
      key_ = crypto.random --size=32
      use-monotonic_ = true

  now-ms_ -> int:
    return use-monotonic_ ? (Time.monotonic-us / 1000) : Time.now.ms-since-epoch

  /**
  Seals $resumption-psk and $cipher-suite-id into an opaque ticket `ByteArray`.
  */
  seal --cipher-suite-id/int --resumption-psk/ByteArray -> ByteArray:
    nonce := crypto.random --size=NONCE-SIZE_
    plaintext := ByteArray (HEADER-SIZE_ + resumption-psk.size)
    plaintext[0] = TICKET-VERSION_
    BIG-ENDIAN.put-uint16 plaintext 1 cipher-suite-id
    BIG-ENDIAN.put-int64 plaintext 3 now-ms_
    plaintext[11] = resumption-psk.size
    plaintext.replace HEADER-SIZE_ resumption-psk

    encryptor := aes.AesGcm.encryptor key_ nonce
    try:
      ct-and-tag := encryptor.encrypt plaintext --authenticated-data=#[TICKET-VERSION_]
      out := ByteArray (NONCE-SIZE_ + ct-and-tag.size)
      out.replace 0 nonce
      out.replace NONCE-SIZE_ ct-and-tag
      return out
    finally:
      encryptor.close

  /**
  Decrypts and authenticates an opaque $ticket, validating expiration against
  $max-lifetime. Returns `null` if malformed, tampered, or expired.
  */
  open ticket/ByteArray --max-lifetime/Duration -> OpenedTicket?:
    min-size := NONCE-SIZE_ + HEADER-SIZE_ + 32 + TAG-SIZE_
    if ticket.size < min-size: return null
    nonce := ticket[..NONCE-SIZE_]
    ct-with-tag := ticket[NONCE-SIZE_..]
    decryptor := aes.AesGcm.decryptor key_ nonce
    plaintext/ByteArray? := null
    err := catch:
      try:
        plaintext = decryptor.decrypt ct-with-tag --authenticated-data=#[TICKET-VERSION_]
      finally:
        decryptor.close
    if err or not plaintext: return null
    if plaintext.size < HEADER-SIZE_: return null
    if plaintext[0] != TICKET-VERSION_: return null

    suite-id := BIG-ENDIAN.uint16 plaintext 1
    issued-at-ms := BIG-ENDIAN.int64 plaintext 3
    psk-len := plaintext[11]
    if HEADER-SIZE_ + psk-len != plaintext.size: return null

    now-ms := now-ms_
    if issued-at-ms > now-ms + 60_000: return null
    if now-ms - issued-at-ms > max-lifetime.in-ms: return null

    psk := plaintext[HEADER-SIZE_..]
    return OpenedTicket --cipher-suite-id=suite-id --issued-at-ms=issued-at-ms --resumption-psk=psk

/**
Builds a TLS 1.3 `NewSessionTicket` handshake message (RFC 8446 Section 4.6.1).
*/
build-new-session-ticket
    --lifetime-seconds/int
    --age-add/int
    --nonce/ByteArray
    --ticket/ByteArray -> ByteArray:
  body := io.Buffer
  body.big-endian.write-uint32 lifetime-seconds
  body.big-endian.write-uint32 age-add
  body.write-byte nonce.size
  body.write nonce
  body.big-endian.write-uint16 ticket.size
  body.write ticket
  body.big-endian.write-uint16 0  // empty extensions
  return encode-handshake-message HS-NEW-SESSION-TICKET body.bytes
