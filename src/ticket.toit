// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.aes
import io
import io show BIG-ENDIAN
import monitor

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

Zero per-session server state is stored in RAM; when no fixed key is passed,
a 32-byte key is generated at boot and rotated automatically with one previous
epoch key retained for seamless validation across rotation boundaries.
*/
class TicketSealer:
  static TICKET-VERSION_ ::= 2
  static NONCE-SIZE_ ::= aes.AesGcm.IV-SIZE
  static TAG-SIZE_ ::= aes.AesGcm.TAG-SIZE
  static HEADER-SIZE_ ::= 1 + 1 + 2 + 8 + 1  // version + key_id + suite_id + issued_at_ms + psk_len

  fixed-key_/bool
  current-key_/ByteArray := ?
  previous-key_/ByteArray? := null
  current-key-id_/int := 0
  rotated-at-us_/int := 0
  mutex_/monitor.Mutex := monitor.Mutex

  constructor key/ByteArray?=null:
    if key:
      if key.size != 32: throw "INVALID_ARGUMENT: ticket-key must be 32 bytes"
      current-key_ = key.copy
      fixed-key_ = true
    else:
      current-key_ = crypto.random --size=32
      fixed-key_ = false
      rotated-at-us_ = Time.monotonic-us

  /** Minimum wire size of a sealed ticket for a 32- or 48-byte PSK. */
  static min-ticket-size -> int:
    return NONCE-SIZE_ + HEADER-SIZE_ + 32 + TAG-SIZE_

  /** Maximum wire size of a sealed ticket for up to a 64-byte PSK. */
  static max-ticket-size -> int:
    return NONCE-SIZE_ + HEADER-SIZE_ + 64 + TAG-SIZE_

  now-ms_ -> int:
    return fixed-key_ ? Time.now.ms-since-epoch : (Time.monotonic-us / 1000)

  /**
  Seals $resumption-psk and $cipher-suite-id into an opaque ticket `ByteArray`.
  */
  seal
      --cipher-suite-id/int
      --resumption-psk/ByteArray
      --rotation-interval/Duration=(Duration --h=12) -> ByteArray:
    key-id := 0
    sealing-key/ByteArray? := null
    mutex_.do:
      if not fixed-key_ and (Time.monotonic-us - rotated-at-us_) >= rotation-interval.in-us:
        if previous-key_: previous-key_.fill 0
        previous-key_ = current-key_
        current-key_ = crypto.random --size=32
        current-key-id_ = (current-key-id_ + 1) & 0xff
        rotated-at-us_ = Time.monotonic-us
      key-id = current-key-id_
      sealing-key = current-key_.copy

    nonce := crypto.random --size=NONCE-SIZE_
    plaintext := ByteArray (HEADER-SIZE_ + resumption-psk.size)
    plaintext[0] = TICKET-VERSION_
    plaintext[1] = key-id
    BIG-ENDIAN.put-uint16 plaintext 2 cipher-suite-id
    BIG-ENDIAN.put-int64 plaintext 4 now-ms_
    plaintext[12] = resumption-psk.size
    plaintext.replace HEADER-SIZE_ resumption-psk

    encryptor := aes.AesGcm.encryptor sealing-key nonce
    try:
      ct-and-tag := encryptor.encrypt plaintext --authenticated-data=#[TICKET-VERSION_]
      out := ByteArray (NONCE-SIZE_ + ct-and-tag.size)
      out.replace 0 nonce
      out.replace NONCE-SIZE_ ct-and-tag
      return out
    finally:
      encryptor.close
      plaintext.fill 0
      sealing-key.fill 0

  /**
  Decrypts and authenticates an opaque $ticket, validating expiration against
  $max-lifetime. Returns `null` if malformed, tampered, or expired.
  */
  open ticket/ByteArray --max-lifetime/Duration -> OpenedTicket?:
    if ticket.size < min-ticket-size or ticket.size > max-ticket-size:
      return null
    nonce := ticket[..NONCE-SIZE_]
    ct-with-tag := ticket[NONCE-SIZE_..]

    keys := []
    mutex_.do:
      keys.add current-key_.copy
      if previous-key_: keys.add previous-key_.copy

    try:
      keys.do: | key-bytes |
        opened := try-open-with-key_ (key-bytes as ByteArray) nonce ct-with-tag max-lifetime
        if opened: return opened
      return null
    finally:
      keys.do: (it as ByteArray).fill 0

  try-open-with-key_
      key/ByteArray
      nonce/ByteArray
      ct-with-tag/ByteArray
      max-lifetime/Duration -> OpenedTicket?:
    decryptor := aes.AesGcm.decryptor key nonce
    plaintext/ByteArray? := null
    try:
      err := catch --unwind=(: it != "INVALID_SIGNATURE" and it != "UNKNOWN_ERROR"):
        plaintext = decryptor.decrypt ct-with-tag --authenticated-data=#[TICKET-VERSION_]
      if err or not plaintext: return null
      if plaintext.size < HEADER-SIZE_: return null
      if plaintext[0] != TICKET-VERSION_: return null

      suite-id := BIG-ENDIAN.uint16 plaintext 2
      issued-at-ms := BIG-ENDIAN.int64 plaintext 4
      psk-len := plaintext[12]
      if HEADER-SIZE_ + psk-len != plaintext.size: return null

      now-ms := now-ms_
      if issued-at-ms > now-ms + 60_000: return null
      if now-ms - issued-at-ms > max-lifetime.in-ms: return null

      psk := plaintext[HEADER-SIZE_..].copy
      return OpenedTicket --cipher-suite-id=suite-id --issued-at-ms=issued-at-ms --resumption-psk=psk
    finally:
      decryptor.close
      if plaintext: plaintext.fill 0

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
