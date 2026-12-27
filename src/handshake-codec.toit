// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.ec show EcKey EcKeyPair
import io
import io show BIG-ENDIAN

import .alert
import .certificate show CERTIFICATE-VERIFY-PAD
import .cipher-suite
import .constants
import .key-schedule
import .record
import .rsa-pss show verify-rsa-pss

/** RFC 8446 Section 4.1.3 TLS 1.2 / TLS 1.1 downgrade random sentinels. */
TLS12-DOWNGRADE-SENTINEL_ ::= #[0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]
TLS11-DOWNGRADE-SENTINEL_ ::= #[0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00]

/** SubjectPublicKeyInfo DER headers for uncompressed NIST EC key_share points. */
SPKI-P256-PREFIX ::= #[
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
  0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
  0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
  0x42, 0x00,
]
SPKI-P521-PREFIX ::= #[
  0x30, 0x81, 0x9b, 0x30, 0x10, 0x06, 0x07, 0x2a,
  0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05,
  0x2b, 0x81, 0x04, 0x00, 0x23, 0x03, 0x81, 0x86,
  0x00,
]

/** Curve parameters of a supported ECDHE NamedGroup. */
class EcdhGroupSpec_:
  curve/string
  point-size/int
  spki-prefix/ByteArray

  constructor .curve .point-size .spki-prefix:

ecdh-group-spec_ group-id/int -> EcdhGroupSpec_?:
  if group-id == GROUP-SECP256R1: return EcdhGroupSpec_ EcKey.CURVE-SECP256R1 65 SPKI-P256-PREFIX
  if group-id == GROUP-SECP384R1: return EcdhGroupSpec_ EcKey.CURVE-SECP384R1 P384-POINT-SIZE SPKI-P384-PREFIX
  if group-id == GROUP-SECP521R1: return EcdhGroupSpec_ EcKey.CURVE-SECP521R1 133 SPKI-P521-PREFIX
  return null

/** Generates an ephemeral ECDHE key pair for supported $group-id (`0x0017`/`0x0018`/`0x0019`). */
generate-ecdh-key-pair group-id/int -> EcKeyPair:
  spec := ecdh-group-spec_ group-id
  if not spec: throw "UNSUPPORTED_GROUP: $group-id"
  return EcKeyPair.generate --curve=spec.curve

/** Exports the uncompressed point (`0x04 || X || Y`) for $group-id from $key-pair. */
encode-ecdh-key-share group-id/int key-pair/EcKeyPair -> ByteArray:
  spec := ecdh-group-spec_ group-id
  if not spec: throw "UNSUPPORTED_GROUP: $group-id"
  prefix-size := spec.spki-prefix.size
  der := key-pair.public-key.der
  if der.size != prefix-size + spec.point-size:
    throw "INTERNAL_ERROR: unexpected SPKI DER length $der.size for group $group-id"
  return der[prefix-size..]

/** Validates a peer's key_exchange point for $group-id and computes the ECDHE shared secret. */
compute-ecdh-shared-secret group-id/int local-private-key/EcKey peer-key-exchange/ByteArray -> ByteArray:
  spec := ecdh-group-spec_ group-id
  if not spec:
    throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Unsupported ECDHE group $group-id")
  point-size := spec.point-size
  prefix := spec.spki-prefix
  if peer-key-exchange.size != point-size or peer-key-exchange[0] != 0x04:
    throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid key_share point for group $group-id")
  spki := ByteArray (prefix.size + point-size)
  spki.replace 0 prefix
  spki.replace prefix.size peer-key-exchange
  shared/ByteArray? := null
  err := catch --unwind=(: is-unrecoverable-error it):
    peer-pub := EcKey.parse-public spki
    shared = local-private-key.compute-shared-secret peer-pub
  if err or not shared:
    throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid peer public key for group $group-id")
  return shared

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

/** PSK candidate retained from `ClientHello.pre_shared_key`. */
class PskCandidate:
  index/int
  identity/ByteArray
  binder/ByteArray

  constructor --.index --.identity --.binder:

/** Server configuration criteria passed to streaming $parse-client-hello. */
class ClientHelloCriteria:
  configured-suites/List
  configured-alpn/List
  expected-sig-scheme/int
  min-ticket-size/int
  max-ticket-size/int
  snapshot-truncation-hashes/Lambda

  constructor
      --.configured-suites
      --.configured-alpn
      --.expected-sig-scheme
      --.min-ticket-size
      --.max-ticket-size
      --.snapshot-truncation-hashes:

/** O(1)-memory parsed summary of a TLS 1.3 `ClientHello`. */
class ParsedClientHello:
  legacy-session-id/ByteArray := #[]
  matched-suite/CipherSuite? := null
  cipher-suites-digest/int := 0

  has-supported-versions-ext/bool := false
  supports-tls13/bool := false

  has-supported-groups-ext/bool := false
  supports-p384-group/bool := false

  has-signature-algorithms-ext/bool := false
  supports-cert-sig-scheme/bool := false

  has-key-share-ext/bool := false
  key-share-count/int := 0
  p384-key-share/ByteArray? := null

  has-sni-ext/bool := false
  server-name/string? := null

  has-alpn-ext/bool := false
  matched-alpn/string? := null
  alpn-digest/int := 0

  record-size-limit/int? := null

  has-psk-modes-ext/bool := false
  supports-psk-dhe-ke/bool := false

  has-psk-ext/bool := false
  psk-candidates/List := []
  truncated-hashes/Map? := null

  /** Whether a `cookie` extension was present (never solicited by this server). */
  has-cookie-ext/bool := false

/**
`io.Reader` over a handshake record stream with a configurable read limit and
byte-exact deferred transcript hashing synced at $sync-transcript.
*/
class HandshakeReader extends io.Reader:
  chunk-supplier_/Lambda
  transcript-sink_/Lambda? := null
  limit_/int? := null
  delivered_/int := 0
  chunk_/ByteArray? := null
  pos_/int := 0

  pending-hash_/Deque := Deque
  pending-pos_/int := 0
  hashed-total_/int := 0
  defer-sync_/bool := false

  constructor .chunk-supplier_ --transcript-sink/Lambda?=null:
    transcript-sink_ = transcript-sink

  /**
  Replaces the transcript sink.

  Bytes that were already synced went to the previous sink; all bytes synced
    from now on go to $sink.
  */
  set-transcript-sink sink/Lambda? -> none:
    transcript-sink_ = sink

  /**
  Calls $block without feeding bytes to the transcript sink, even when more
    data is pulled from the record stream.

  Afterwards the caller decides with $sync-transcript or
    $discard-unsynced-transcript what happens to the bytes consumed so far.
  */
  defer-transcript [block] -> any:
    defer-sync_ = true
    try:
      return block.call
    finally:
      defer-sync_ = false

  /**
  Consumes all bytes read so far without feeding them to the transcript sink.

  Used for messages that are not part of the transcript, like a TLS 1.2
    `HelloRequest` (RFC 5246 Section 7.4.1.1).
  */
  discard-unsynced-transcript -> none:
    sink := transcript-sink_
    transcript-sink_ = null
    try:
      sync-transcript
    finally:
      transcript-sink_ = sink

  /** Limits total bytes delivered from the underlying stream to $limit. */
  set-limit limit/int? -> none:
    limit_ = limit

  /** Feeds all bytes consumed from this `io.Reader` so far into `transcript-sink_`. */
  sync-transcript -> none:
    target := processed
    remaining := target - hashed-total_
    while remaining > 0:
      head := pending-hash_.first as ByteArray
      avail := head.size - pending-pos_
      take := min avail remaining
      if transcript-sink_:
        transcript-sink_.call head pending-pos_ (pending-pos_ + take)
      pending-pos_ += take
      hashed-total_ += take
      remaining -= take
      if pending-pos_ == head.size:
        pending-hash_.remove-first
        pending-pos_ = 0

  read_ -> ByteArray?:
    if not defer-sync_: sync-transcript
    if limit_ != null and delivered_ >= limit_:
      return null
    while chunk_ == null or pos_ >= chunk_.size:
      next := chunk-supplier_.call
      if next == null: return null
      chunk_ = next as ByteArray
      pos_ = 0
    avail := chunk_.size - pos_
    take := limit_ != null ? (min avail (limit_ - delivered_)) : avail
    if take <= 0: return null
    slice := chunk_[pos_ .. pos_ + take]
    pos_ += take
    delivered_ += take
    pending-hash_.add slice
    return slice

  /** Returns `true` if unread bytes remain inside the last pulled record chunk. */
  has-buffered-chunk -> bool:
    return (buffered-size > 0) or (chunk_ != null and pos_ < chunk_.size)

/**
Streams and parses a `ClientHello` message from $reader in O(1) memory,
matching against $criteria without materializing unbounded wire lists.
*/
parse-client-hello reader/HandshakeReader criteria/ClientHelloCriteria -> ParsedClientHello:
  reader.set-limit 4
  msg-type/int := 0
  body-len/int := 0
  header-err := catch --unwind=(: it != io.Reader.UNEXPECTED-END-OF-READER):
    msg-type = reader.read-byte
    body-len = reader.big-endian.read-uint24
  if header-err:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated ClientHello header")
  if msg-type != HS-CLIENT-HELLO:
    throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected ClientHello, got $msg-type")
  if body-len < 38:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "ClientHello too short")
  if body-len > MAX-CLIENT-HELLO-SIZE:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "ClientHello exceeds maximum size")

  end-offset := 4 + body-len
  reader.set-limit end-offset

  ch := ParsedClientHello

  parse-err := catch --unwind=(: it != io.Reader.UNEXPECTED-END-OF-READER):
    legacy-version := reader.big-endian.read-uint16
    if legacy-version != TLS-VERSION-12:
      throw (TlsAlertException.fatal ALERT-PROTOCOL-VERSION "Invalid ClientHello legacy_version")

    // Skip 32-byte client random (still hashed into transcript via reader.sync-transcript).
    reader.skip 32

    session-id-len := reader.read-byte
    if session-id-len > 32 or reader.processed + session-id-len > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid legacy_session_id length")
    ch.legacy-session-id = reader.read-bytes session-id-len

    if reader.processed + 2 > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated cipher_suites")
    suites-len := reader.big-endian.read-uint16
    if suites-len < 2 or (suites-len & 1) != 0 or suites-len > MAX-CIPHER-SUITES-BYTES or reader.processed + suites-len > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid cipher_suites length")

    // Select highest-priority server cipher suite offered by the client in O(1) RAM.
    best-rank := criteria.configured-suites.size
    suites-hash := 0x811c9dc5
    (suites-len / 2).repeat:
      suite-id := reader.big-endian.read-uint16
      suites-hash = mix-hash_ suites-hash suite-id
      for rank := 0; rank < best-rank; rank++:
        candidate := criteria.configured-suites[rank] as CipherSuite
        if candidate.id == suite-id:
          ch.matched-suite = candidate
          best-rank = rank
          break
    ch.cipher-suites-digest = suites-hash

    if reader.processed + 1 > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated compression methods")
    comp-len := reader.read-byte
    if comp-len != 1 or reader.processed + comp-len > end-offset:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid legacy_compression_methods length")
    comp := reader.read-byte
    if comp != 0:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Non-null compression method")

    if reader.processed < end-offset:
      if reader.processed + 2 > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated extensions length")
      exts-len := reader.big-endian.read-uint16
      if reader.processed + exts-len != end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "ClientHello extensions length mismatch")

      seen-extensions := []
      saw-psk := false

      while reader.processed < end-offset:
        if saw-psk:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "pre_shared_key must be the last extension")
        if reader.processed + 4 > end-offset:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated extension header")
        ext-type := reader.big-endian.read-uint16
        ext-len := reader.big-endian.read-uint16
        if reader.processed + ext-len > end-offset:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Extension exceeds ClientHello")
        if seen-extensions.size >= MAX-CLIENT-HELLO-EXTENSIONS:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Too many ClientHello extensions")
        if seen-extensions.contains ext-type:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Duplicate extension $ext-type")
        seen-extensions.add ext-type

        ext-end := reader.processed + ext-len

        if ext-type == EXT-SUPPORTED-VERSIONS:
          ch.has-supported-versions-ext = true
          if ext-len < 3:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid supported_versions length")
          list-len := reader.read-byte
          if list-len < 2 or (list-len & 1) != 0 or reader.processed + list-len != ext-end:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid supported_versions list")
          (list-len / 2).repeat:
            if reader.big-endian.read-uint16 == TLS-VERSION-13:
              ch.supports-tls13 = true

        else if ext-type == EXT-SUPPORTED-GROUPS:
          ch.has-supported-groups-ext = true
          if ext-len < 2:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid supported_groups length")
          list-len := reader.big-endian.read-uint16
          if list-len < 2 or (list-len & 1) != 0 or reader.processed + list-len != ext-end:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid supported_groups list")
          (list-len / 2).repeat:
            if reader.big-endian.read-uint16 == GROUP-SECP384R1:
              ch.supports-p384-group = true

        else if ext-type == EXT-SIGNATURE-ALGORITHMS:
          ch.has-signature-algorithms-ext = true
          if ext-len < 2:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid signature_algorithms length")
          list-len := reader.big-endian.read-uint16
          if list-len < 2 or (list-len & 1) != 0 or reader.processed + list-len != ext-end:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid signature_algorithms list")
          (list-len / 2).repeat:
            if reader.big-endian.read-uint16 == criteria.expected-sig-scheme:
              ch.supports-cert-sig-scheme = true

        else if ext-type == EXT-KEY-SHARE:
          ch.has-key-share-ext = true
          if ext-len < 2:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid key_share length")
          shares-len := reader.big-endian.read-uint16
          if reader.processed + shares-len != ext-end:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid key_share list length")
          seen-groups := []
          while reader.processed < ext-end:
            if reader.processed + 4 > ext-end:
              throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated key_share entry")
            group := reader.big-endian.read-uint16
            kex-len := reader.big-endian.read-uint16
            if kex-len < 1 or reader.processed + kex-len > ext-end:
              throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid key_share entry length")
            if seen-groups.size >= MAX-KEY-SHARES:
              throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Too many key_share entries")
            if seen-groups.contains group:
              throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Duplicate key_share group")
            seen-groups.add group
            ch.key-share-count++
            if group == GROUP-SECP384R1:
              if kex-len != P384-POINT-SIZE:
                throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid secp384r1 key_share length")
              ch.p384-key-share = reader.read-bytes kex-len
            else:
              // Stream past X25519MLKEM768 / GREASE / X25519 without allocating buffers.
              reader.skip kex-len

        else if ext-type == EXT-ALPN:
          ch.has-alpn-ext = true
          if ext-len < 2:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ALPN extension")
          list-len := reader.big-endian.read-uint16
          if list-len < 2 or reader.processed + list-len != ext-end:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ALPN list length")
          best-alpn-rank := criteria.configured-alpn.size
          alpn-hash := 0x811c9dc5
          while reader.processed < ext-end:
            proto-len := reader.read-byte
            if proto-len < 1 or proto-len > MAX-ALPN-PROTO-LEN or reader.processed + proto-len > ext-end:
              throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ALPN protocol length")
            proto-bytes := reader.read-bytes proto-len
            proto-bytes.do: alpn-hash = mix-hash_ alpn-hash it
            alpn-hash = mix-hash_ alpn-hash 0x100
            if not criteria.configured-alpn.is-empty:
              proto-str := proto-bytes.to-string-non-throwing
              for rank := 0; rank < best-alpn-rank; rank++:
                if criteria.configured-alpn[rank] == proto-str:
                  ch.matched-alpn = proto-str
                  best-alpn-rank = rank
                  break
          ch.alpn-digest = alpn-hash

        else if ext-type == EXT-SERVER-NAME:
          ch.has-sni-ext = true
          if ext-len < 2:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid SNI extension")
          list-len := reader.big-endian.read-uint16
          if list-len < 3 or reader.processed + list-len != ext-end:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid SNI list length")
          while reader.processed < ext-end:
            if reader.processed + 3 > ext-end:
              throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated SNI entry")
            name-type := reader.read-byte
            name-len := reader.big-endian.read-uint16
            if name-len < 1 or name-len > MAX-SNI-HOST-LEN or reader.processed + name-len > ext-end:
              throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid SNI name length")
            if name-type == 0:
              if ch.server-name != null:
                // RFC 6066 Section 3: MUST NOT contain more than one name of the same name_type.
                throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Duplicate SNI host_name")
              name-bytes := reader.read-bytes name-len
              if not is-valid-sni-hostname_ name-bytes:
                throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid SNI host_name syntax")
              ch.server-name = name-bytes.to-string
            else:
              reader.skip name-len

        else if ext-type == EXT-RECORD-SIZE-LIMIT:
          if ext-len != 2:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid record_size_limit length")
          limit := reader.big-endian.read-uint16
          if limit < 64:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "record_size_limit < 64")
          ch.record-size-limit = limit

        else if ext-type == EXT-PSK-KEY-EXCHANGE-MODES:
          ch.has-psk-modes-ext = true
          if ext-len < 2:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid psk_key_exchange_modes length")
          modes-len := reader.read-byte
          if modes-len < 1 or reader.processed + modes-len != ext-end:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid psk_key_exchange_modes list")
          modes-len.repeat:
            if reader.read-byte == PSK-DHE-KE:
              ch.supports-psk-dhe-ke = true

        else if ext-type == EXT-PRE-SHARED-KEY:
          ch.has-psk-ext = true
          saw-psk = true
          if ext-len < 6:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid pre_shared_key extension")
          identities-len := reader.big-endian.read-uint16
          if identities-len < 7 or reader.processed + identities-len + 2 > ext-end:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid pre_shared_key identities length")
          ids-end := reader.processed + identities-len
          candidates := []
          identity-count := 0
          while reader.processed < ids-end:
            if reader.processed + 2 > ids-end:
              throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated PSK identity length")
            id-len := reader.big-endian.read-uint16
            if id-len < 1 or reader.processed + id-len + 4 > ids-end:
              throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid PSK identity entry")
            if id-len >= criteria.min-ticket-size and id-len <= criteria.max-ticket-size and candidates.size < MAX-RETAINED-PSK-CANDIDATES:
              id-bytes := reader.read-bytes id-len
              candidates.add (PskIdentity_ identity-count id-bytes)
            else:
              reader.skip id-len
            reader.skip 4  // obfuscated_ticket_age
            identity-count++

          // Sync exact transcript up to the byte immediately before binders_len.
          reader.sync-transcript
          ch.truncated-hashes = (criteria.snapshot-truncation-hashes.call) as Map

          binders-len := reader.big-endian.read-uint16
          if binders-len < 33 or reader.processed + binders-len != ext-end:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid pre_shared_key binders length")
          binder-count := 0
          candidate-cursor := 0
          while reader.processed < ext-end:
            binder-len := reader.read-byte
            if binder-len < 32 or reader.processed + binder-len > ext-end:
              throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid PSK binder entry")
            candidate/PskIdentity_? := candidate-cursor < candidates.size ? candidates[candidate-cursor] : null
            if candidate and candidate.index == binder-count:
              binder-bytes := reader.read-bytes binder-len
              ch.psk-candidates.add (PskCandidate --index=binder-count --identity=candidate.identity --binder=binder-bytes)
              candidate-cursor++
            else:
              reader.skip binder-len
            binder-count++
          if binder-count != identity-count:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "PSK identities/binders count mismatch")

        else:
          if ext-type == EXT-COOKIE: ch.has-cookie-ext = true
          // Unknown or ignored extensions (including RFC 6066 max_fragment_length,
          // superseded here by record_size_limit) are skipped.
          reader.skip ext-len

        if reader.processed != ext-end:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Extension length underflow/overflow")

  if parse-err:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated ClientHello body")
  if reader.processed != end-offset:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "ClientHello length mismatch")

  reader.sync-transcript
  return ch

/** PSK identity retained while streaming `pre_shared_key` identities, before its binder is read. */
class PskIdentity_:
  index/int
  identity/ByteArray

  constructor .index .identity:

mix-hash_ h/int value/int -> int:
  return ((h ^ value) * 0x01000193) & 0xffffffff

is-valid-sni-hostname_ bytes/ByteArray -> bool:
  if bytes.is-empty or bytes.size > MAX-SNI-HOST-LEN: return false
  if bytes[0] == '.' or bytes[bytes.size - 1] == '.': return false
  prev-dot := false
  bytes.do: | b |
    if b == '.':
      if prev-dot: return false
      prev-dot = true
    else:
      prev-dot = false
      is-alpha := ('a' <= b and b <= 'z') or ('A' <= b and b <= 'Z')
      is-digit := '0' <= b and b <= '9'
      if not (is-alpha or is-digit or b == '-' or b == '_'):
        return false
  return true

/** Wraps a handshake $body with the 4-byte TLS handshake header ($msg-type + uint24 length). */
encode-handshake-message msg-type/int body/ByteArray -> ByteArray:
  out := ByteArray (4 + body.size)
  out[0] = msg-type
  BIG-ENDIAN.put-uint24 out 1 body.size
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
  exts.write (encode-extension_ EXT-SUPPORTED-VERSIONS #[0x03, 0x04])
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
$record-writer's coalesced handshake flight buffer.
*/
write-certificate-message
    --certificates/List
    --key-schedule/KeySchedule
    --record-writer/RecordWriter
    --context/ByteArray=#[] -> none:
  cert-list-len := 0
  certificates.do: | der |
    cert-list-len += 3 + (der as ByteArray).size + 2

  body-len := 1 + context.size + 3 + cert-list-len
  header := ByteArray 8 + context.size
  header[0] = HS-CERTIFICATE
  BIG-ENDIAN.put-uint24 header 1 body-len
  header[4] = context.size  // certificate_request_context
  header.replace 5 context
  BIG-ENDIAN.put-uint24 header (5 + context.size) cert-list-len
  key-schedule.add-transcript header
  record-writer.write-handshake-flight header

  certificates.do: | item |
    der := item as ByteArray
    entry-len := ByteArray 3
    BIG-ENDIAN.put-uint24 entry-len 0 der.size
    key-schedule.add-transcript entry-len
    record-writer.write-handshake-flight entry-len

    key-schedule.add-transcript der
    record-writer.write-handshake-flight der

    // Empty per-certificate extensions (uint16 0).
    cert-exts := #[0x00, 0x00]
    key-schedule.add-transcript cert-exts
    record-writer.write-handshake-flight cert-exts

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

/** Encoded `ClientHello` plus optional PSK truncation offset for binder insertion. */
class BuiltClientHello:
  bytes/ByteArray
  psk-truncation-end/int?

  constructor .bytes .psk-truncation-end=null:

/**
Builder for a TLS 1.3 `ClientHello` message.

The values are fields, and not arguments, on purpose: the compiler analyzes
  a method separately for each combination of its argument types. With this
  many optional values there would be tens of thousands of combinations.

If $psk-identity is set, `pre_shared_key` is encoded last with a zero binder
  placeholder. If $tls12-cipher-suite-ids is set, then TLS 1.2 is offered as
  well, with these suites.
*/
class ClientHelloBuilder:
  random/ByteArray := #[]
  legacy-session-id/ByteArray := #[]
  cipher-suites/List := []
  server-name/string? := null
  alpn-protocols/List := []
  supported-groups/List := []
  offered-group/int := 0
  key-share/ByteArray := #[]
  signature-algorithms/List := []
  signature-algorithms-cert/List? := null
  record-size-limit/int? := null
  max-fragment-length/int? := null
  cookie/ByteArray? := null
  psk-identity/ByteArray? := null
  obfuscated-ticket-age/int := 0
  psk-binder-len/int := 0
  tls12-cipher-suite-ids/List? := null

  build -> BuiltClientHello:
    offer-tls12 := tls12-cipher-suite-ids != null
    exts := io.Buffer

    // server_name (omitted if empty).
    if server-name and not server-name.is-empty:
      name-bytes := server-name.to-byte-array
      sni := ByteArray (5 + name-bytes.size)
      BIG-ENDIAN.put-uint16 sni 0 (3 + name-bytes.size)
      sni[2] = 0x00  // host_name
      BIG-ENDIAN.put-uint16 sni 3 name-bytes.size
      sni.replace 5 name-bytes
      exts.write (encode-extension_ EXT-SERVER-NAME sni)

    // supported_versions (0x0304, and 0x0303 if TLS 1.2 is offered).
    if offer-tls12:
      exts.write (encode-extension_ EXT-SUPPORTED-VERSIONS #[4, 0x03, 0x04, 0x03, 0x03])
    else:
      exts.write (encode-extension_ EXT-SUPPORTED-VERSIONS #[2, 0x03, 0x04])

    if offer-tls12:
      // ec_point_formats: uncompressed only (RFC 8422 Section 5.1.2).
      exts.write (encode-extension_ EXT-EC-POINT-FORMATS #[1, 0])
      // extended_master_secret (RFC 7627).
      exts.write (encode-extension_ EXT-EXTENDED-MASTER-SECRET #[])
      // renegotiation_info with an empty renegotiated_connection (RFC 5746).
      exts.write (encode-extension_ EXT-RENEGOTIATION-INFO #[0])

    // supported_groups.
    groups-buf := ByteArray (2 + supported-groups.size * 2)
    BIG-ENDIAN.put-uint16 groups-buf 0 (supported-groups.size * 2)
    supported-groups.size.repeat:
      BIG-ENDIAN.put-uint16 groups-buf (2 + it * 2) (supported-groups[it] as int)
    exts.write (encode-extension_ EXT-SUPPORTED-GROUPS groups-buf)

    // signature_algorithms and (if it differs) signature_algorithms_cert.
    exts.write (encode-extension_ EXT-SIGNATURE-ALGORITHMS (encode-uint16-list_ signature-algorithms))
    if signature-algorithms-cert and signature-algorithms-cert != signature-algorithms:
      exts.write (encode-extension_ EXT-SIGNATURE-ALGORITHMS-CERT (encode-uint16-list_ signature-algorithms-cert))

    // alpn.
    if not alpn-protocols.is-empty:
      alpn-list := io.Buffer
      alpn-protocols.do: | proto |
        pb := (proto as string).to-byte-array
        alpn-list.write-byte pb.size
        alpn-list.write pb
      alpn-items := alpn-list.bytes
      alpn-payload := ByteArray (2 + alpn-items.size)
      BIG-ENDIAN.put-uint16 alpn-payload 0 alpn-items.size
      alpn-payload.replace 2 alpn-items
      exts.write (encode-extension_ EXT-ALPN alpn-payload)

    // record_size_limit (RFC 8449).
    if record-size-limit:
      rsl := ByteArray 2
      BIG-ENDIAN.put-uint16 rsl 0 record-size-limit
      exts.write (encode-extension_ EXT-RECORD-SIZE-LIMIT rsl)

    // max_fragment_length (RFC 6066) for peers that ignore record_size_limit.
    if max-fragment-length:
      exts.write (encode-extension_ EXT-MAX-FRAGMENT-LENGTH #[max-fragment-length])

    // cookie (RFC 8446 Section 4.2.2, echoed after HelloRetryRequest).
    if cookie:
      ck := ByteArray (2 + cookie.size)
      BIG-ENDIAN.put-uint16 ck 0 cookie.size
      ck.replace 2 cookie
      exts.write (encode-extension_ EXT-COOKIE ck)

    // key_share.
    ks-len := 4 + key-share.size
    ks-payload := ByteArray (2 + ks-len)
    BIG-ENDIAN.put-uint16 ks-payload 0 ks-len
    BIG-ENDIAN.put-uint16 ks-payload 2 offered-group
    BIG-ENDIAN.put-uint16 ks-payload 4 key-share.size
    ks-payload.replace 6 key-share
    exts.write (encode-extension_ EXT-KEY-SHARE ks-payload)

    // psk_key_exchange_modes (always advertised so servers may issue NewSessionTicket).
    exts.write (encode-extension_ EXT-PSK-KEY-EXCHANGE-MODES #[1, PSK-DHE-KE])

    // pre_shared_key (MUST be the LAST extension).
    psk-trunc-end/int? := null
    if psk-identity:
      id-entry-len := 2 + psk-identity.size + 4
      binders-len := 1 + psk-binder-len
      psk-payload := ByteArray (2 + id-entry-len + 2 + binders-len)
      BIG-ENDIAN.put-uint16 psk-payload 0 id-entry-len
      BIG-ENDIAN.put-uint16 psk-payload 2 psk-identity.size
      psk-payload.replace 4 psk-identity
      BIG-ENDIAN.put-uint32 psk-payload (4 + psk-identity.size) obfuscated-ticket-age
      binders-offset := 2 + id-entry-len
      BIG-ENDIAN.put-uint16 psk-payload binders-offset binders-len
      psk-payload[binders-offset + 2] = psk-binder-len
      exts.write (encode-extension_ EXT-PRE-SHARED-KEY psk-payload)

    exts-bytes := exts.bytes
    body := io.Buffer
    body.big-endian.write-uint16 TLS-VERSION-12
    body.write random
    body.write-byte legacy-session-id.size
    body.write legacy-session-id
    tls12-count := offer-tls12 ? tls12-cipher-suite-ids.size : 0
    body.big-endian.write-uint16 ((cipher-suites.size + tls12-count) * 2)
    cipher-suites.do:
      body.big-endian.write-uint16 (it as CipherSuite).id
    if offer-tls12:
      tls12-cipher-suite-ids.do:
        body.big-endian.write-uint16 (it as int)
    body.write #[1, 0]  // legacy_compression_methods = [0]
    body.big-endian.write-uint16 exts-bytes.size
    body.write exts-bytes

    msg := encode-handshake-message HS-CLIENT-HELLO body.bytes
    if psk-identity:
      psk-trunc-end = msg.size - (2 + 1 + psk-binder-len)
    return BuiltClientHello msg psk-trunc-end

/**
Checks that every entry of $protocols can be encoded as an ALPN protocol name.

Throws `"INVALID_ARGUMENT: ..."` otherwise.
*/
validate-alpn-protocols protocols/List -> none:
  protocols.do: | proto |
    if proto is not string: throw "INVALID_ARGUMENT: alpn-protocols must contain strings"
    size := (proto as string).size
    if size < 1 or size > MAX-ALPN-PROTO-LEN:
      throw "INVALID_ARGUMENT: ALPN protocol names must be 1..255 bytes"

encode-uint16-list_ values/List -> ByteArray:
  out := ByteArray (2 + values.size * 2)
  BIG-ENDIAN.put-uint16 out 0 (values.size * 2)
  values.size.repeat:
    BIG-ENDIAN.put-uint16 out (2 + it * 2) (values[it] as int)
  return out

/** Builds an empty client `Certificate` message echoing $context for `CertificateRequest`. */
build-empty-client-certificate context/ByteArray -> ByteArray:
  body := ByteArray (1 + context.size + 3)
  body[0] = context.size
  body.replace 1 context
  // certificate_list length = 0 (already zero-initialized in remaining 3 bytes).
  return encode-handshake-message HS-CERTIFICATE body

/** Decoded 4-byte handshake message header. */
class HandshakeHeader:
  /** Handshake message type. */
  msg-type/int
  /** Body length in bytes. */
  body-len/int
  /** Reader offset (`processed`) one past the message body. */
  end-offset/int

  constructor .msg-type .body-len .end-offset:

/**
Reads the 4-byte TLS handshake header and limits $reader to the message body.
*/
parse-handshake-header reader/HandshakeReader --expected-type/int?=null --max-len/int=MAX-CLIENT-HELLO-SIZE -> HandshakeHeader:
  base := reader.processed
  reader.set-limit (base + 4)
  msg-type/int := 0
  body-len/int := 0
  err := catch --unwind=(: it != io.Reader.UNEXPECTED-END-OF-READER):
    msg-type = reader.read-byte
    body-len = reader.big-endian.read-uint24
  if err:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated handshake header")
  if expected-type != null and msg-type != expected-type:
    throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected handshake type $expected-type, got $msg-type")
  if body-len > max-len:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Handshake message exceeds maximum size $max-len")
  end-offset := reader.processed + body-len
  reader.set-limit end-offset
  return HandshakeHeader msg-type body-len end-offset

/** Parsed TLS 1.3 `ServerHello` or `HelloRetryRequest`. */
class ParsedServerHello:
  is-hrr/bool := false
  random/ByteArray := #[]
  legacy-session-id/ByteArray := #[]
  cipher-suite-id/int := 0
  selected-version/int? := null
  selected-group/int? := null
  key-share/ByteArray? := null
  cookie/ByteArray? := null
  selected-psk-identity/int? := null

  // TLS 1.2 only (in TLS 1.3 these are part of `EncryptedExtensions`).
  extended-master-secret/bool := false
  secure-renegotiation/bool := false
  alpn-protocol/string? := null
  max-fragment-length/int? := null
  record-size-limit/int? := null

  /** Whether the server selected TLS 1.2. */
  is-tls12 -> bool: return selected-version == TLS-VERSION-12

/**
Parses a `ServerHello` or `HelloRetryRequest` from $reader.

If $allow-tls12 is true, a TLS 1.2 `ServerHello` is accepted as well. Its
  extensions are validated against $offered-alpn, $offered-sni,
  $offered-record-size-limit, and $offered-max-fragment-length.
*/
parse-server-hello reader/HandshakeReader
    --allow-tls12/bool=false
    --offered-alpn/List=[]
    --offered-sni/bool=false
    --offered-record-size-limit/bool=false
    --offered-max-fragment-length/int?=null -> ParsedServerHello:
  hdr := parse-handshake-header reader --expected-type=HS-SERVER-HELLO --max-len=MAX-SERVER-HELLO-SIZE
  end-offset := hdr.end-offset
  sh := ParsedServerHello
  tls12-only := []

  err := catch --unwind=(: it != io.Reader.UNEXPECTED-END-OF-READER):
    legacy-version := reader.big-endian.read-uint16
    if legacy-version != TLS-VERSION-12:
      throw (TlsAlertException.fatal ALERT-PROTOCOL-VERSION "Invalid ServerHello legacy_version")
    sh.random = reader.read-bytes 32
    sh.is-hrr = sh.random == HRR-RANDOM
    if not sh.is-hrr:
      tail := sh.random[24..32]
      if tail == TLS12-DOWNGRADE-SENTINEL_ or tail == TLS11-DOWNGRADE-SENTINEL_:
        throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "TLS 1.3 downgrade sentinel detected")

    sid-len := reader.read-byte
    if sid-len > 32 or reader.processed + sid-len > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ServerHello session ID")
    sh.legacy-session-id = reader.read-bytes sid-len
    if reader.processed + 3 > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated ServerHello body")
    sh.cipher-suite-id = reader.big-endian.read-uint16
    comp-method := reader.read-byte
    if comp-method != 0:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid ServerHello compression method")

    // TLS 1.2 ServerHellos may omit the extensions block entirely.
    has-extensions := reader.processed < end-offset
    if not has-extensions and not allow-tls12:
      throw (TlsAlertException.fatal ALERT-MISSING-EXTENSION "Missing ServerHello extensions")
    if has-extensions:
      if reader.processed + 2 > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated ServerHello extensions length")
      exts-len := reader.big-endian.read-uint16
      if reader.processed + exts-len != end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ServerHello extensions length")

    seen := {}
    while reader.processed < end-offset:
      if reader.processed + 4 > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated ServerHello extension header")
      ext-type := reader.big-endian.read-uint16
      ext-len := reader.big-endian.read-uint16
      if reader.processed + ext-len > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated ServerHello extension body")
      if seen.contains ext-type:
        throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Duplicate ServerHello extension $ext-type")
      seen.add ext-type

      if ext-type == EXT-SUPPORTED-VERSIONS:
        if ext-len != 2:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ServerHello supported_versions length")
        sh.selected-version = reader.big-endian.read-uint16
      else if ext-type == EXT-KEY-SHARE:
        if sh.is-hrr:
          if ext-len != 2:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid HRR key_share length")
          sh.selected-group = reader.big-endian.read-uint16
        else:
          if ext-len < 4:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ServerHello key_share")
          sh.selected-group = reader.big-endian.read-uint16
          ks-len := reader.big-endian.read-uint16
          if 4 + ks-len != ext-len:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "ServerHello key_share length mismatch")
          sh.key-share = reader.read-bytes ks-len
      else if ext-type == EXT-COOKIE:
        if not sh.is-hrr or ext-len < 3:
          throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unexpected cookie extension")
        ck-len := reader.big-endian.read-uint16
        if 2 + ck-len != ext-len:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid cookie extension length")
        sh.cookie = reader.read-bytes ck-len
      else if ext-type == EXT-PRE-SHARED-KEY:
        if sh.is-hrr or ext-len != 2:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid ServerHello pre_shared_key")
        sh.selected-psk-identity = reader.big-endian.read-uint16
      else if allow-tls12 and not sh.is-hrr:
        // Extensions that are only valid in a TLS 1.2 ServerHello.
        tls12-only.add ext-type
        parse-tls12-server-hello-extension_ reader sh ext-type ext-len
            --offered-alpn=offered-alpn
            --offered-sni=offered-sni
            --offered-record-size-limit=offered-record-size-limit
            --offered-max-fragment-length=offered-max-fragment-length
      else:
        throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unsupported ServerHello extension $ext-type")

  if err:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated ServerHello")
  if sh.selected-version == null and allow-tls12 and not sh.is-hrr:
    // No supported_versions: the server negotiated TLS 1.2 (RFC 8446 Section 4.1.3).
    if sh.key-share != null or sh.selected-psk-identity != null:
      throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "TLS 1.3 extension in TLS 1.2 ServerHello")
    sh.selected-version = TLS-VERSION-12
  else if sh.selected-version != TLS-VERSION-13:
    // Includes supported_versions selecting 0x0303 (RFC 8446 Section 4.2.1).
    throw (TlsAlertException.fatal ALERT-PROTOCOL-VERSION "Server did not select TLS 1.3")
  else if not tls12-only.is-empty:
    throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unsupported ServerHello extension $tls12-only.first")
  reader.sync-transcript
  return sh

parse-tls12-server-hello-extension_ reader/HandshakeReader sh/ParsedServerHello ext-type/int ext-len/int
    --offered-alpn/List
    --offered-sni/bool
    --offered-record-size-limit/bool
    --offered-max-fragment-length/int? -> none:
  if ext-type == EXT-EXTENDED-MASTER-SECRET:
    if ext-len != 0:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid extended_master_secret")
    sh.extended-master-secret = true
  else if ext-type == EXT-RENEGOTIATION-INFO:
    // RFC 5746 Section 3.4: must be an empty renegotiated_connection.
    if ext-len != 1 or reader.read-byte != 0:
      throw (TlsAlertException.fatal ALERT-HANDSHAKE-FAILURE "Invalid renegotiation_info")
    sh.secure-renegotiation = true
  else if ext-type == EXT-EC-POINT-FORMATS:
    if ext-len < 2:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ec_point_formats")
    list-len := reader.read-byte
    if 1 + list-len != ext-len:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ec_point_formats length")
    formats := reader.read-bytes list-len
    // RFC 8422 Section 5.2: uncompressed must be supported.
    if (formats.index-of 0) < 0:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server does not support uncompressed points")
  else if ext-type == EXT-SERVER-NAME:
    if not offered-sni or ext-len != 0:
      throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unexpected ServerHello server_name")
  else if ext-type == EXT-ALPN:
    if offered-alpn.is-empty or ext-len < 4:
      throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unexpected ServerHello ALPN")
    list-len := reader.big-endian.read-uint16
    proto-len := reader.read-byte
    if 2 + list-len != ext-len or 1 + proto-len != list-len or proto-len == 0:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ServerHello ALPN")
    proto := (reader.read-bytes proto-len).to-string-non-throwing
    if not offered-alpn.contains proto:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server selected unoffered ALPN protocol")
    sh.alpn-protocol = proto
  else if ext-type == EXT-RECORD-SIZE-LIMIT:
    if not offered-record-size-limit or ext-len != 2:
      throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unexpected record_size_limit")
    rsl := reader.big-endian.read-uint16
    if rsl < 64:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server record_size_limit < 64")
    sh.record-size-limit = rsl
  else if ext-type == EXT-MAX-FRAGMENT-LENGTH:
    if not offered-max-fragment-length or ext-len != 1:
      throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unexpected max_fragment_length")
    mfl := reader.read-byte
    if mfl != offered-max-fragment-length:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server echoed different max_fragment_length")
    sh.max-fragment-length = mfl
  else:
    throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unsupported ServerHello extension $ext-type")

/** Parsed `EncryptedExtensions` fields. */
class ParsedEncryptedExtensions:
  alpn-protocol/string? := null
  record-size-limit/int? := null
  /** Echoed RFC 6066 `max_fragment_length` code (`1`..`4`), or `null`. */
  max-fragment-length/int? := null

/** Parses and strictly validates `EncryptedExtensions` against solicited client extensions. */
parse-encrypted-extensions
    reader/HandshakeReader
    --offered-alpn/List
    --offered-sni/bool
    --offered-record-size-limit/bool
    --offered-max-fragment-length/int?=null -> ParsedEncryptedExtensions:
  hdr := parse-handshake-header reader --expected-type=HS-ENCRYPTED-EXTENSIONS --max-len=MAX-ENCRYPTED-EXTENSIONS-SIZE
  end-offset := hdr.end-offset
  out := ParsedEncryptedExtensions

  err := catch --unwind=(: it != io.Reader.UNEXPECTED-END-OF-READER):
    if reader.processed + 2 > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated EncryptedExtensions")
    exts-len := reader.big-endian.read-uint16
    if reader.processed + exts-len != end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid EncryptedExtensions length")
    seen := {}
    while reader.processed < end-offset:
      if reader.processed + 4 > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated EncryptedExtensions item")
      ext-type := reader.big-endian.read-uint16
      ext-len := reader.big-endian.read-uint16
      if reader.processed + ext-len > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "EncryptedExtensions item overflow")
      if seen.contains ext-type:
        throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Duplicate EncryptedExtensions $ext-type")
      seen.add ext-type

      if ext-type == EXT-SERVER-NAME:
        if not offered-sni or ext-len != 0:
          throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unexpected EncryptedExtensions server_name")
      else if ext-type == EXT-SUPPORTED-GROUPS:
        if ext-len < 4:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid EncryptedExtensions supported_groups")
        list-len := reader.big-endian.read-uint16
        if list-len < 2 or (list-len & 1) != 0 or 2 + list-len != ext-len:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid EncryptedExtensions supported_groups length")
        reader.skip list-len
      else if ext-type == EXT-ALPN:
        if offered-alpn.is-empty or ext-len < 4:
          throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unexpected EncryptedExtensions ALPN")
        list-len := reader.big-endian.read-uint16
        proto-len := reader.read-byte
        if 2 + list-len != ext-len or 1 + proto-len != list-len or proto-len == 0:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid EncryptedExtensions ALPN")
        proto := (reader.read-bytes proto-len).to-string-non-throwing
        if not offered-alpn.contains proto:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server selected unoffered ALPN protocol")
        out.alpn-protocol = proto
      else if ext-type == EXT-RECORD-SIZE-LIMIT:
        if not offered-record-size-limit or ext-len != 2:
          throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unexpected record_size_limit")
        rsl := reader.big-endian.read-uint16
        if rsl < 64:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server record_size_limit < 64")
        out.record-size-limit = rsl
      else if ext-type == EXT-MAX-FRAGMENT-LENGTH:
        if not offered-max-fragment-length or ext-len != 1:
          throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unexpected max_fragment_length")
        mfl := reader.read-byte
        // RFC 6066 Section 4: the echoed value MUST equal the requested one.
        if mfl != offered-max-fragment-length:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server echoed different max_fragment_length")
        out.max-fragment-length = mfl
      else:
        throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unsolicited EncryptedExtensions $ext-type")

  if err:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated EncryptedExtensions")
  reader.sync-transcript
  return out

/** A parsed `CertificateRequest`. */
class ParsedCertificateRequest:
  /** The `certificate_request_context` (TLS 1.3), to echo in the `Certificate`. */
  context/ByteArray
  /** The signature schemes the server accepts in `CertificateVerify`. */
  signature-algorithms/List

  constructor .context .signature-algorithms:

/**
Parses a TLS 1.3 `CertificateRequest` body after its 4-byte header has already
  been read.

The `signature_algorithms` extension is mandatory (RFC 8446 Section 4.3.2).
*/
parse-certificate-request-body reader/HandshakeReader end-offset/int -> ParsedCertificateRequest:
  ctx := #[]
  schemes := []
  err := catch --unwind=(: it != io.Reader.UNEXPECTED-END-OF-READER):
    if reader.processed + 1 > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated CertificateRequest")
    ctx-len := reader.read-byte
    if reader.processed + ctx-len + 2 > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid CertificateRequest context")
    ctx = reader.read-bytes ctx-len
    exts-len := reader.big-endian.read-uint16
    if reader.processed + exts-len != end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid CertificateRequest extensions")
    seen := {}
    while reader.processed < end-offset:
      if reader.processed + 4 > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated CertificateRequest extension")
      ext-type := reader.big-endian.read-uint16
      ext-len := reader.big-endian.read-uint16
      if reader.processed + ext-len > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "CertificateRequest extension overflow")
      if seen.contains ext-type:
        throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Duplicate CertificateRequest extension $ext-type")
      seen.add ext-type
      if ext-type == EXT-SIGNATURE-ALGORITHMS:
        if ext-len < 4:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid CertificateRequest signature_algorithms")
        list-len := reader.big-endian.read-uint16
        if list-len < 2 or (list-len & 1) != 0 or 2 + list-len != ext-len:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid CertificateRequest signature_algorithms list")
        (list-len / 2).repeat: schemes.add reader.big-endian.read-uint16
      else:
        reader.skip ext-len
    if not seen.contains EXT-SIGNATURE-ALGORITHMS:
      throw (TlsAlertException.fatal ALERT-MISSING-EXTENSION "CertificateRequest missing signature_algorithms")
  if err:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated CertificateRequest")
  reader.sync-transcript
  return ParsedCertificateRequest ctx schemes

/** Parses server `Certificate` message body after its header, returning DER certificate chain. */
parse-certificate-message-body reader/HandshakeReader end-offset/int -> List:
  certs := []
  err := catch --unwind=(: it != io.Reader.UNEXPECTED-END-OF-READER):
    if reader.processed + 4 > end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated Certificate message")
    ctx-len := reader.read-byte
    if ctx-len != 0:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Non-empty server certificate_request_context")
    list-len := reader.big-endian.read-uint24
    if reader.processed + list-len != end-offset:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid Certificate list length")
    while reader.processed < end-offset:
      if certs.size >= MAX-CERT-CHAIN-LENGTH:
        throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain exceeds $MAX-CERT-CHAIN-LENGTH certs")
      if reader.processed + 3 > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated CertificateEntry length")
      der-len := reader.big-endian.read-uint24
      if der-len == 0 or reader.processed + der-len + 2 > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid CertificateEntry DER length")
      certs.add (reader.read-bytes der-len)
      ext-len := reader.big-endian.read-uint16
      if ext-len != 0:
        throw (TlsAlertException.fatal ALERT-UNSUPPORTED-EXTENSION "Unsolicited CertificateEntry extension")
  if err:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated Certificate message")
  reader.sync-transcript
  return certs

/**
Verifies the server's `CertificateVerify` handshake message body against $leaf-spki-der
and $transcript-hash (`ecdsa_*` and `rsa_pss_rsae_*`).
*/
verify-server-certificate-verify
    body/ByteArray
    --leaf-spki-der/ByteArray
    --transcript-hash/ByteArray
    --offered-schemes/List -> none:
  if body.size < 6:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated CertificateVerify")
  scheme := BIG-ENDIAN.uint16 body 0
  sig-len := BIG-ENDIAN.uint16 body 2
  if 4 + sig-len != body.size:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid CertificateVerify length")
  if not offered-schemes.contains scheme:
    throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server used unoffered CertificateVerify scheme $scheme")

  sig := body[4..]
  // Build RFC 8446 Section 4.4.3 signed content: 64 * 0x20 || context || 0x00 || hash.
  context := "TLS 1.3, server CertificateVerify".to-byte-array
  signed-msg := ByteArray (64 + context.size + 1 + transcript-hash.size)
  signed-msg.replace 0 CERTIFICATE-VERIFY-PAD
  signed-msg.replace 64 context
  signed-msg.replace (64 + context.size + 1) transcript-hash

  verified := false
  if scheme == SIGNATURE-ECDSA-SECP256R1-SHA256:
    verified = (spki-matches-ec-prefix_ leaf-spki-der SPKI-P256-PREFIX 91) and
        (verify-ecdsa-cert-verify_ leaf-spki-der signed-msg sig EcKey.SHA-256)
  else if scheme == SIGNATURE-ECDSA-SECP384R1-SHA384:
    verified = (spki-matches-ec-prefix_ leaf-spki-der SPKI-P384-PREFIX 120) and
        (verify-ecdsa-cert-verify_ leaf-spki-der signed-msg sig EcKey.SHA-384)
  else if scheme == SIGNATURE-ECDSA-SECP521R1-SHA512:
    verified = (spki-matches-ec-prefix_ leaf-spki-der SPKI-P521-PREFIX 158) and
        (verify-ecdsa-cert-verify_ leaf-spki-der signed-msg sig EcKey.SHA-512)
  else if scheme == SIGNATURE-RSA-PSS-RSAE-SHA256:
    verified = verify-rsa-pss leaf-spki-der signed-msg sig --hash-bits=256
  else if scheme == SIGNATURE-RSA-PSS-RSAE-SHA384:
    verified = verify-rsa-pss leaf-spki-der signed-msg sig --hash-bits=384
  else if scheme == SIGNATURE-RSA-PSS-RSAE-SHA512:
    verified = verify-rsa-pss leaf-spki-der signed-msg sig --hash-bits=512
  else:
    throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Unsupported CertificateVerify scheme $scheme")

  if not verified:
    throw (TlsAlertException.fatal ALERT-DECRYPT-ERROR "Server CertificateVerify signature invalid")

spki-matches-ec-prefix_ spki-der/ByteArray prefix/ByteArray expected-size/int -> bool:
  if spki-der.size != expected-size: return false
  if spki-der[..prefix.size] != prefix: return false
  return spki-der[prefix.size] == 0x04

verify-ecdsa-cert-verify_ spki-der/ByteArray message/ByteArray signature/ByteArray hash-id/int -> bool:
  ok := false
  catch --unwind=(: is-unrecoverable-error it):
    pub := EcKey.parse-public spki-der
    ok = pub.verify message signature --hash=hash-id
  return ok

/** Parsed TLS 1.3 post-handshake `NewSessionTicket` message. */
class ParsedNewSessionTicket:
  lifetime-s/int
  age-add/int
  nonce/ByteArray
  ticket/ByteArray

  constructor --.lifetime-s --.age-add --.nonce --.ticket:

/** Parses a `NewSessionTicket` body (excluding 4-byte handshake header). */
parse-new-session-ticket body/ByteArray -> ParsedNewSessionTicket:
  if body.size < 13:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated NewSessionTicket")
  lifetime-s := BIG-ENDIAN.uint32 body 0
  age-add := BIG-ENDIAN.uint32 body 4
  nonce-len := body[8]
  pos := 9 + nonce-len
  if pos + 2 > body.size:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid NewSessionTicket nonce")
  nonce := body[9..pos]
  ticket-len := BIG-ENDIAN.uint16 body pos
  pos += 2
  if ticket-len == 0 or ticket-len > 4096 or pos + ticket-len + 2 > body.size:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid NewSessionTicket ticket length")
  ticket := body[pos .. pos + ticket-len]
  pos += ticket-len
  exts-len := BIG-ENDIAN.uint16 body pos
  pos += 2
  if pos + exts-len != body.size:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid NewSessionTicket extensions")
  return ParsedNewSessionTicket
      --lifetime-s=lifetime-s
      --age-add=age-add
      --nonce=nonce
      --ticket=ticket
