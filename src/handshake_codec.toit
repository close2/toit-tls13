// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.ec show EcKey EcKeyPair
import io
import io show BIG-ENDIAN

import .alert
import .key-schedule
import .record

/** TLS 1.3 handshake message types (RFC 8446 Section 4). */
HS-CLIENT-HELLO ::= 1
HS-SERVER-HELLO ::= 2
HS-NEW-SESSION-TICKET ::= 4
HS-ENCRYPTED-EXTENSIONS ::= 8
HS-CERTIFICATE ::= 11
HS-CERTIFICATE-VERIFY ::= 15
HS-FINISHED ::= 20
HS-KEY-UPDATE ::= 24

/** TLS protocol version constants. */
TLS-VERSION-12 ::= 0x0303
TLS-VERSION-13 ::= 0x0304

/** TLS NamedGroup `secp384r1` (`0x0018`). */
GROUP-SECP384R1 ::= 0x0018

/** PSK key exchange modes (RFC 8446 Section 4.2.9). */
PSK-KE ::= 0
PSK-DHE-KE ::= 1

/** TLS extension types. */
EXT-SERVER-NAME ::= 0x0000
EXT-SUPPORTED-GROUPS ::= 0x000a
EXT-SIGNATURE-ALGORITHMS ::= 0x000d
EXT-ALPN ::= 0x0010
EXT-RECORD-SIZE-LIMIT ::= 0x001c
EXT-PRE-SHARED-KEY ::= 0x0029
EXT-SUPPORTED-VERSIONS ::= 0x002b
EXT-PSK-KEY-EXCHANGE-MODES ::= 0x002d
EXT-KEY-SHARE ::= 0x0033

/** Special `HelloRetryRequest.random` constant (RFC 8446 Section 4.1.3). */
HRR-RANDOM ::= #[
  0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
  0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
  0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
  0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
]

/** Constant 23-byte SubjectPublicKeyInfo DER header for uncompressed `secp384r1` keys. */
SPKI-P384-PREFIX ::= #[
  0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86,
  0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
  0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
]

/** Uncompressed `secp384r1` point size (`0x04 || X || Y`). */
P384-POINT-SIZE ::= 97

/** Exports the 97-byte uncompressed `secp384r1` point from $key-pair. */
encode-p384-key-share key-pair/EcKeyPair -> ByteArray:
  der := key-pair.public-key.der
  if der.size != 23 + P384-POINT-SIZE:
    throw "INTERNAL_ERROR: unexpected P-384 SPKI DER length $der.size"
  return der[23..]

/**
Validates a peer's 97-byte `secp384r1` key share and computes the 48-byte ECDHE shared secret.
*/
compute-p384-shared-secret local-private-key/EcKey peer-key-exchange/ByteArray -> ByteArray:
  if peer-key-exchange.size != P384-POINT-SIZE or peer-key-exchange[0] != 0x04:
    throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid secp384r1 key_share point")
  spki := ByteArray (SPKI-P384-PREFIX.size + P384-POINT-SIZE)
  spki.replace 0 SPKI-P384-PREFIX
  spki.replace SPKI-P384-PREFIX.size peer-key-exchange
  shared/ByteArray? := null
  err := catch:
    peer-pub := EcKey.parse-public spki
    shared = local-private-key.compute-shared-secret peer-pub
  if err or not shared:
    throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid secp384r1 peer public key")
  return shared

/** PSK identity entry offered inside `ClientHello.pre_shared_key`. */
class PskOfferedIdentity:
  identity/ByteArray
  obfuscated-ticket-age/int

  constructor --.identity --.obfuscated-ticket-age:

/** Minimal parsed representation of a TLS 1.3 `ClientHello`. */
class ParsedClientHello:
  legacy-session-id/ByteArray := #[]
  cipher-suites/List := []
  supported-versions/List := []
  supported-groups/List := []
  signature-algorithms/List := []
  p384-key-share/ByteArray? := null
  has-key-share-extension/bool := false
  server-name/string? := null
  alpn-protocols/List := []
  record-size-limit/int? := null
  psk-modes/List := []
  psk-identities/List := []
  psk-binders/List := []
  truncated-transcript-hash/ByteArray? := null

/**
Streaming handshake byte reader that pulls chunks lazily and feeds **only**
consumed bytes into an optional $KeySchedule transcript hasher.
*/
class HandshakeStreamReader:
  chunk-supplier_/Lambda
  key-schedule_/KeySchedule? := null
  chunk_/ByteArray? := null
  pos_/int := 0
  total-read_/int := 0

  constructor .chunk-supplier_ --key-schedule/KeySchedule?=null:
    key-schedule_ = key-schedule

  total-read -> int:
    return total-read_

  set-key-schedule key-schedule/KeySchedule? -> none:
    key-schedule_ = key-schedule

  has-unread-in-chunk -> bool:
    return chunk_ != null and pos_ < chunk_.size

  ensure-chunk_ -> none:
    while chunk_ == null or pos_ >= chunk_.size:
      next := chunk-supplier_.call
      if next == null:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Unexpected EOF in handshake message")
      chunk_ = next as ByteArray
      pos_ = 0

  read-uint8 -> int:
    ensure-chunk_
    b := chunk_[pos_]
    if key-schedule_: key-schedule_.add-transcript chunk_ pos_ (pos_ + 1)
    pos_++
    total-read_++
    return b

  read-uint16 -> int:
    b0 := read-uint8
    b1 := read-uint8
    return (b0 << 8) | b1

  read-uint24 -> int:
    b0 := read-uint8
    b1 := read-uint8
    b2 := read-uint8
    return (b0 << 16) | (b1 << 8) | b2

  read-uint32 -> int:
    b0 := read-uint8
    b1 := read-uint8
    b2 := read-uint8
    b3 := read-uint8
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3

  read-bytes count/int -> ByteArray:
    if count < 0: throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Negative length")
    if count == 0: return #[]
    out := ByteArray count
    offset := 0
    while offset < count:
      ensure-chunk_
      avail := chunk_.size - pos_
      take := min avail (count - offset)
      if key-schedule_: key-schedule_.add-transcript chunk_ pos_ (pos_ + take)
      out.replace offset chunk_ pos_ (pos_ + take)
      pos_ += take
      offset += take
      total-read_ += take
    return out

  skip count/int -> none:
    if count < 0: throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Negative skip length")
    remaining := count
    while remaining > 0:
      ensure-chunk_
      avail := chunk_.size - pos_
      take := min avail remaining
      if key-schedule_: key-schedule_.add-transcript chunk_ pos_ (pos_ + take)
      pos_ += take
      remaining -= take
      total-read_ += take

/**
Streams and parses a `ClientHello` message from $stream into $ParsedClientHello
without allocating a buffer for the entire `ClientHello` packet.
*/
parse-client-hello stream/HandshakeStreamReader key-schedule/KeySchedule -> ParsedClientHello:
  msg-type := stream.read-uint8
  if msg-type != HS-CLIENT-HELLO:
    throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected ClientHello, got $msg-type")
  body-len := stream.read-uint24
  if body-len < 38:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "ClientHello too short")
  end-offset := stream.total-read + body-len

  ch := ParsedClientHello

  legacy-version := stream.read-uint16
  if legacy-version != TLS-VERSION-12:
    throw (TlsAlertException.fatal ALERT-PROTOCOL-VERSION "Invalid ClientHello legacy_version")

  // Skip 32-byte client random (still hashed into transcript by stream).
  stream.skip 32

  session-id-len := stream.read-uint8
  if session-id-len > 32:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "legacy_session_id > 32 bytes")
  ch.legacy-session-id = stream.read-bytes session-id-len

  if stream.total-read + 2 > end-offset:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated cipher_suites")
  suites-len := stream.read-uint16
  if suites-len < 2 or (suites-len & 1) != 0 or stream.total-read + suites-len > end-offset:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid cipher_suites length")
  (suites-len / 2).repeat:
    ch.cipher-suites.add stream.read-uint16

  if stream.total-read + 1 > end-offset:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated compression methods")
  comp-len := stream.read-uint8
  if comp-len != 1 or stream.total-read + comp-len > end-offset:
    throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid legacy_compression_methods length")
  comp := stream.read-uint8
  if comp != 0:
    throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Non-null compression method")

  if stream.total-read == end-offset:
    return ch
  if stream.total-read + 2 > end-offset:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated extensions length")
  exts-len := stream.read-uint16
  if stream.total-read + exts-len != end-offset:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "ClientHello extensions length mismatch")

  seen-extensions := {}
  saw-psk := false

  while stream.total-read < end-offset:
    if saw-psk:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "pre_shared_key must be the last extension")
    if stream.total-read + 4 > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated extension header")
    ext-type := stream.read-uint16
    ext-len := stream.read-uint16
    if stream.total-read + ext-len > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Extension exceeds ClientHello")
    if seen-extensions.contains ext-type:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Duplicate extension $ext-type")
    seen-extensions.add ext-type

    ext-end := stream.total-read + ext-len

    if ext-type == EXT-SUPPORTED-VERSIONS:
      if ext-len < 3:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid supported_versions length")
      list-len := stream.read-uint8
      if list-len < 2 or (list-len & 1) != 0 or stream.total-read + list-len != ext-end:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid supported_versions list")
      (list-len / 2).repeat:
        ch.supported-versions.add stream.read-uint16

    else if ext-type == EXT-SUPPORTED-GROUPS:
      if ext-len < 2:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid supported_groups length")
      list-len := stream.read-uint16
      if list-len < 2 or (list-len & 1) != 0 or stream.total-read + list-len != ext-end:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid supported_groups list")
      (list-len / 2).repeat:
        ch.supported-groups.add stream.read-uint16

    else if ext-type == EXT-SIGNATURE-ALGORITHMS:
      if ext-len < 2:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid signature_algorithms length")
      list-len := stream.read-uint16
      if list-len < 2 or (list-len & 1) != 0 or stream.total-read + list-len != ext-end:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid signature_algorithms list")
      (list-len / 2).repeat:
        ch.signature-algorithms.add stream.read-uint16

    else if ext-type == EXT-KEY-SHARE:
      ch.has-key-share-extension = true
      if ext-len < 2:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid key_share length")
      shares-len := stream.read-uint16
      if stream.total-read + shares-len != ext-end:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid key_share list length")
      seen-groups := {}
      while stream.total-read < ext-end:
        if stream.total-read + 4 > ext-end:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated key_share entry")
        group := stream.read-uint16
        kex-len := stream.read-uint16
        if kex-len < 1 or stream.total-read + kex-len > ext-end:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid key_share entry length")
        if seen-groups.contains group:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Duplicate key_share group")
        seen-groups.add group
        if group == GROUP-SECP384R1:
          if kex-len != P384-POINT-SIZE:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid secp384r1 key_share length")
          ch.p384-key-share = stream.read-bytes kex-len
        else:
          // Stream past X25519MLKEM768 / GREASE / X25519 without allocating buffers.
          stream.skip kex-len

    else if ext-type == EXT-ALPN:
      if ext-len < 2:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ALPN extension")
      list-len := stream.read-uint16
      if list-len < 2 or stream.total-read + list-len != ext-end:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ALPN list length")
      while stream.total-read < ext-end:
        proto-len := stream.read-uint8
        if proto-len < 1 or stream.total-read + proto-len > ext-end:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ALPN protocol length")
        proto-bytes := stream.read-bytes proto-len
        ch.alpn-protocols.add proto-bytes.to-string-non-throwing

    else if ext-type == EXT-SERVER-NAME:
      if ext-len < 2:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid SNI extension")
      list-len := stream.read-uint16
      if list-len < 3 or stream.total-read + list-len != ext-end:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid SNI list length")
      while stream.total-read < ext-end:
        if stream.total-read + 3 > ext-end:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated SNI entry")
        name-type := stream.read-uint8
        name-len := stream.read-uint16
        if name-len < 1 or stream.total-read + name-len > ext-end:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid SNI name length")
        if name-type == 0 and ch.server-name == null:
          ch.server-name = (stream.read-bytes name-len).to-string-non-throwing
        else:
          stream.skip name-len

    else if ext-type == EXT-RECORD-SIZE-LIMIT:
      if ext-len != 2:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid record_size_limit length")
      limit := stream.read-uint16
      if limit < 64:
        throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "record_size_limit < 64")
      ch.record-size-limit = limit

    else if ext-type == EXT-PSK-KEY-EXCHANGE-MODES:
      if ext-len < 2:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid psk_key_exchange_modes length")
      modes-len := stream.read-uint8
      if modes-len < 1 or stream.total-read + modes-len != ext-end:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid psk_key_exchange_modes list")
      modes-len.repeat:
        ch.psk-modes.add stream.read-uint8

    else if ext-type == EXT-PRE-SHARED-KEY:
      saw-psk = true
      if ext-len < 6:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid pre_shared_key extension")
      identities-len := stream.read-uint16
      if identities-len < 7 or stream.total-read + identities-len + 2 > ext-end:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid pre_shared_key identities length")
      ids-end := stream.total-read + identities-len
      while stream.total-read < ids-end:
        if stream.total-read + 2 > ids-end:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated PSK identity length")
        id-len := stream.read-uint16
        if id-len < 1 or stream.total-read + id-len + 4 > ids-end:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid PSK identity entry")
        identity := stream.read-bytes id-len
        age := stream.read-uint32
        ch.psk-identities.add (PskOfferedIdentity --identity=identity --obfuscated-ticket-age=age)

      // Snapshot truncated ClientHello hash immediately before the binders length field.
      ch.truncated-transcript-hash = key-schedule.transcript-hash

      binders-len := stream.read-uint16
      if binders-len < 33 or stream.total-read + binders-len != ext-end:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid pre_shared_key binders length")
      while stream.total-read < ext-end:
        binder-len := stream.read-uint8
        if binder-len < 32 or stream.total-read + binder-len > ext-end:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid PSK binder entry")
        ch.psk-binders.add (stream.read-bytes binder-len)
      if ch.psk-binders.size != ch.psk-identities.size:
        throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "PSK identities/binders count mismatch")

    else:
      stream.skip ext-len

    if stream.total-read != ext-end:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Extension length underflow/overflow")

  return ch

/** Wraps a handshake $body with the 4-byte TLS handshake header ($msg-type + uint24 length). */
encode-handshake-message msg-type/int body/ByteArray -> ByteArray:
  out := ByteArray (4 + body.size)
  out[0] = msg-type
  out[1] = (body.size >> 16) & 0xff
  out[2] = (body.size >> 8) & 0xff
  out[3] = body.size & 0xff
  out.replace 4 body
  return out

encode-extension_ ext-type/int payload/ByteArray -> ByteArray:
  out := ByteArray (4 + payload.size)
  BIG-ENDIAN.put-uint16 out 0 ext-type
  BIG-ENDIAN.put-uint16 out 2 payload.size
  out.replace 4 payload
  return out

/** Builds a TLS 1.3 `HelloRetryRequest` message requesting `secp384r1` (`0x0018`). */
build-hello-retry-request
    --legacy-session-id/ByteArray
    --cipher-suite-id/int -> ByteArray:
  exts := io.Buffer
  // supported_versions (0x002b): 0x0304
  exts.write (encode-extension_ EXT-SUPPORTED-VERSIONS #[0x03, 0x04])
  // key_share (0x0033): selected_group = 0x0018
  exts.write (encode-extension_ EXT-KEY-SHARE #[0x00, 0x18])
  exts-bytes := exts.bytes

  body := io.Buffer
  body.big-endian.write-uint16 TLS-VERSION-12
  body.write HRR-RANDOM
  body.write-byte legacy-session-id.size
  body.write legacy-session-id
  body.big-endian.write-uint16 cipher-suite-id
  body.write-byte 0x00
  body.big-endian.write-uint16 exts-bytes.size
  body.write exts-bytes
  return encode-handshake-message HS-SERVER-HELLO body.bytes

/** Builds a TLS 1.3 `ServerHello` message. */
build-server-hello
    --random/ByteArray
    --legacy-session-id/ByteArray
    --cipher-suite-id/int
    --p384-key-share/ByteArray
    --selected-psk-identity/int?=null -> ByteArray:
  exts := io.Buffer
  exts.write (encode-extension_ EXT-SUPPORTED-VERSIONS #[0x03, 0x04])

  ks-payload := ByteArray (4 + p384-key-share.size)
  BIG-ENDIAN.put-uint16 ks-payload 0 GROUP-SECP384R1
  BIG-ENDIAN.put-uint16 ks-payload 2 p384-key-share.size
  ks-payload.replace 4 p384-key-share
  exts.write (encode-extension_ EXT-KEY-SHARE ks-payload)

  if selected-psk-identity != null:
    psk-payload := ByteArray 2
    BIG-ENDIAN.put-uint16 psk-payload 0 selected-psk-identity
    exts.write (encode-extension_ EXT-PRE-SHARED-KEY psk-payload)

  exts-bytes := exts.bytes

  body := io.Buffer
  body.big-endian.write-uint16 TLS-VERSION-12
  body.write random
  body.write-byte legacy-session-id.size
  body.write legacy-session-id
  body.big-endian.write-uint16 cipher-suite-id
  body.write-byte 0x00
  body.big-endian.write-uint16 exts-bytes.size
  body.write exts-bytes
  return encode-handshake-message HS-SERVER-HELLO body.bytes

/**
Builds `EncryptedExtensions` containing **strictly solicited** extensions only.
*/
build-encrypted-extensions
    --selected-alpn/string?=null
    --record-size-limit/int?=null
    --echo-empty-sni/bool=false -> ByteArray:
  exts := io.Buffer
  if echo-empty-sni:
    exts.write (encode-extension_ EXT-SERVER-NAME #[])
  if record-size-limit:
    rsl := ByteArray 2
    BIG-ENDIAN.put-uint16 rsl 0 record-size-limit
    exts.write (encode-extension_ EXT-RECORD-SIZE-LIMIT rsl)
  if selected-alpn:
    proto := selected-alpn.to-byte-array
    alpn := ByteArray (3 + proto.size)
    BIG-ENDIAN.put-uint16 alpn 0 (1 + proto.size)
    alpn[2] = proto.size
    alpn.replace 3 proto
    exts.write (encode-extension_ EXT-ALPN alpn)

  exts-bytes := exts.bytes
  body := ByteArray (2 + exts-bytes.size)
  BIG-ENDIAN.put-uint16 body 0 exts-bytes.size
  body.replace 2 exts-bytes
  return encode-handshake-message HS-ENCRYPTED-EXTENSIONS body

/**
Streams the TLS 1.3 `Certificate` message directly into $key-schedule and
$record-writer without copying the entire DER chain into one buffer.
*/
write-certificate-message
    --certificates/List
    --key-schedule/KeySchedule
    --record-writer/RecordWriter -> none:
  cert-list-len := 0
  certificates.do: | der |
    cert-list-len += 3 + (der as ByteArray).size + 2

  body-len := 1 + 3 + cert-list-len
  header := #[
    HS-CERTIFICATE,
    (body-len >> 16) & 0xff,
    (body-len >> 8) & 0xff,
    body-len & 0xff,
    0x00,  // certificate_request_context (empty)
    (cert-list-len >> 16) & 0xff,
    (cert-list-len >> 8) & 0xff,
    cert-list-len & 0xff,
  ]
  key-schedule.add-transcript header
  record-writer.write-encrypted header --content-type=RECORD-TYPE-HANDSHAKE

  certificates.do: | item |
    der := item as ByteArray
    entry-len := #[
      (der.size >> 16) & 0xff,
      (der.size >> 8) & 0xff,
      der.size & 0xff,
    ]
    key-schedule.add-transcript entry-len
    record-writer.write-encrypted entry-len --content-type=RECORD-TYPE-HANDSHAKE

    key-schedule.add-transcript der
    record-writer.write-encrypted der --content-type=RECORD-TYPE-HANDSHAKE

    // Empty per-certificate extensions (uint16 0).
    cert-exts := #[0x00, 0x00]
    key-schedule.add-transcript cert-exts
    record-writer.write-encrypted cert-exts --content-type=RECORD-TYPE-HANDSHAKE

/** Builds a TLS 1.3 `CertificateVerify` handshake message. */
build-certificate-verify --signature-scheme/int --signature/ByteArray -> ByteArray:
  body := ByteArray (4 + signature.size)
  BIG-ENDIAN.put-uint16 body 0 signature-scheme
  BIG-ENDIAN.put-uint16 body 2 signature.size
  body.replace 4 signature
  return encode-handshake-message HS-CERTIFICATE-VERIFY body

/** Builds a TLS 1.3 `Finished` handshake message. */
build-finished verify-data/ByteArray -> ByteArray:
  return encode-handshake-message HS-FINISHED verify-data

/** Builds a TLS 1.3 `KeyUpdate` handshake message (`0` = update_not_requested, `1` = update_requested). */
build-key-update --request-update/bool=false -> ByteArray:
  return encode-handshake-message HS-KEY-UPDATE #[request-update ? 1 : 0]
