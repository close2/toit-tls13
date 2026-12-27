// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.aes
import crypto.sha show Sha256
import io
import io show BIG-ENDIAN
import monitor

import .constants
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

Wire format: `key_id(1) || nonce(12) || AES-GCM(header || psk) || tag(16)`.
  The cleartext `key_id` selects the sealing key on open. The additional
  authenticated data binds the ticket to the format version, the `key_id`, and
  a SHA-256 digest of the SNI host name and negotiated ALPN protocol, so a
  ticket only resumes a connection with the same SNI and ALPN.
*/
class TicketSealer:
  static TICKET-VERSION_ ::= 3
  static NONCE-SIZE_ ::= aes.AesGcm.IV-SIZE
  static TAG-SIZE_ ::= aes.AesGcm.TAG-SIZE
  static KEY-ID-SIZE_ ::= 1
  static HEADER-SIZE_ ::= 1 + 2 + 8 + 1  // version + suite_id + issued_at_ms + psk_len
  static CLOCK-SKEW-MS_ ::= 60_000

  fixed-key_/bool
  current-key_/ByteArray := ?
  previous-key_/ByteArray? := null
  current-key-id_/int := 0
  previous-key-id_/int := -1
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
    return KEY-ID-SIZE_ + NONCE-SIZE_ + HEADER-SIZE_ + 32 + TAG-SIZE_

  /** Maximum wire size of a sealed ticket for up to a 64-byte PSK. */
  static max-ticket-size -> int:
    return KEY-ID-SIZE_ + NONCE-SIZE_ + HEADER-SIZE_ + 64 + TAG-SIZE_

  /**
  Computes the 32-byte binding digest of $server-name (SNI) and $alpn that
    $seal and $open authenticate.
  */
  static binding --server-name/string? --alpn/string? -> ByteArray:
    h := Sha256
    len := ByteArray 2
    if server-name:
      lower := server-name.to-ascii-lower
      BIG-ENDIAN.put-uint16 len 0 lower.size
      h.add #[1]
      h.add len
      h.add lower
    else:
      h.add #[0]
    if alpn:
      BIG-ENDIAN.put-uint16 len 0 alpn.size
      h.add #[1]
      h.add len
      h.add alpn
    else:
      h.add #[0]
    return h.get

  /** Zeroes current and previous sealing keys. */
  close -> none:
    mutex_.do:
      current-key_.fill 0
      if previous-key_:
        previous-key_.fill 0
        previous-key_ = null
      previous-key-id_ = -1

  now-ms_ -> int:
    return fixed-key_ ? Time.now.ms-since-epoch : (Time.monotonic-us / 1000)

  static aad_ key-id/int binding/ByteArray -> ByteArray:
    aad := ByteArray (2 + binding.size)
    aad[0] = TICKET-VERSION_
    aad[1] = key-id
    aad.replace 2 binding
    return aad

  /**
  Seals $resumption-psk and $cipher-suite-id into an opaque ticket `ByteArray`,
    bound to $binding (see $TicketSealer.binding).
  */
  seal
      --cipher-suite-id/int
      --resumption-psk/ByteArray
      --rotation-interval/Duration=(Duration --h=12)
      --binding/ByteArray=#[] -> ByteArray:
    key-id := 0
    sealing-key/ByteArray? := null
    mutex_.do:
      if not fixed-key_ and (Time.monotonic-us - rotated-at-us_) >= rotation-interval.in-us:
        if previous-key_: previous-key_.fill 0
        previous-key_ = current-key_
        previous-key-id_ = current-key-id_
        current-key_ = crypto.random --size=32
        current-key-id_ = (current-key-id_ + 1) & 0xff
        rotated-at-us_ = Time.monotonic-us
      key-id = current-key-id_
      sealing-key = current-key_.copy

    nonce := crypto.random --size=NONCE-SIZE_
    plaintext := ByteArray (HEADER-SIZE_ + resumption-psk.size)
    plaintext[0] = TICKET-VERSION_
    BIG-ENDIAN.put-uint16 plaintext 1 cipher-suite-id
    BIG-ENDIAN.put-int64 plaintext 3 now-ms_
    plaintext[11] = resumption-psk.size
    plaintext.replace HEADER-SIZE_ resumption-psk

    encryptor := aes.AesGcm.encryptor sealing-key nonce
    try:
      ct-and-tag := encryptor.encrypt plaintext --authenticated-data=(aad_ key-id binding)
      out := ByteArray (KEY-ID-SIZE_ + NONCE-SIZE_ + ct-and-tag.size)
      out[0] = key-id
      out.replace KEY-ID-SIZE_ nonce
      out.replace (KEY-ID-SIZE_ + NONCE-SIZE_) ct-and-tag
      return out
    finally:
      encryptor.close
      plaintext.fill 0
      sealing-key.fill 0

  /**
  Decrypts and authenticates an opaque $ticket, validating the $binding and
    expiration against $max-lifetime.

  Returns `null` if the ticket is malformed, tampered, bound to a different
    SNI/ALPN, sealed with an unknown or retired key, or expired.
  */
  open ticket/ByteArray --max-lifetime/Duration --binding/ByteArray=#[] -> OpenedTicket?:
    if ticket.size < min-ticket-size or ticket.size > max-ticket-size:
      return null
    key-id := ticket[0]
    nonce := ticket[KEY-ID-SIZE_..KEY-ID-SIZE_ + NONCE-SIZE_]
    ct-with-tag := ticket[KEY-ID-SIZE_ + NONCE-SIZE_..]

    key/ByteArray? := null
    mutex_.do:
      if key-id == current-key-id_:
        key = current-key_.copy
      else if previous-key_ and key-id == previous-key-id_:
        key = previous-key_.copy
    if not key: return null

    try:
      return try-open-with-key_ key key-id nonce ct-with-tag max-lifetime binding
    finally:
      key.fill 0

  try-open-with-key_
      key/ByteArray
      key-id/int
      nonce/ByteArray
      ct-with-tag/ByteArray
      max-lifetime/Duration
      binding/ByteArray -> OpenedTicket?:
    decryptor := aes.AesGcm.decryptor key nonce
    plaintext/ByteArray? := null
    try:
      err := catch --unwind=(: it != "INVALID_SIGNATURE" and it != "UNKNOWN_ERROR"):
        plaintext = decryptor.decrypt ct-with-tag --authenticated-data=(aad_ key-id binding)
      if err or not plaintext: return null
      if plaintext.size < HEADER-SIZE_: return null
      if plaintext[0] != TICKET-VERSION_: return null

      suite-id := BIG-ENDIAN.uint16 plaintext 1
      issued-at-ms := BIG-ENDIAN.int64 plaintext 3
      psk-len := plaintext[11]
      if HEADER-SIZE_ + psk-len != plaintext.size: return null

      now-ms := now-ms_
      if issued-at-ms > now-ms + CLOCK-SKEW-MS_: return null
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
