// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import io
import io show BIG-ENDIAN

import .alert
import .cipher-suite
import .constants
import .key-schedule

/** Chunk size per `Aead_.add` call when encrypting, to keep transient heap small. */
AEAD-CHUNK-SIZE_ ::= 512
/** Maximum dummy ChangeCipherSpec records permitted during a handshake. */
MAX-CCS-RECORDS_ ::= 2
/** Maximum consecutive non-payload control records permitted before aborting. */
MAX-CONTROL-RECORDS_ ::= 16
/** Handshake flight coalescing buffer size. */
HS-CORK-SIZE_ ::= 1024
/** The wire buffer of a $RecordWriter grows in steps of this size. */
WIRE-BUF-GRANULARITY_ ::= 256
/** Padding slack tolerated on top of a negotiated RFC 6066 `max_fragment_length`. */
MFL-PADDING-SLACK_ ::= 256

/**
Returns the plaintext size in bytes for an RFC 6066 `max_fragment_length` $code
  (`1` = 512, `2` = 1024, `3` = 2048, `4` = 4096), or `null` for invalid codes.
*/
max-fragment-length-bytes code/int -> int?:
  if 1 <= code <= 4: return 1 << (8 + code)
  return null

/**
Per-direction AEAD key, IV, and 64-bit record sequence number (RFC 8446 Section 5.3).
*/
class TrafficKeys:
  key_/ByteArray? := null
  iv_/ByteArray? := null
  seq_/int := 0

  constructor --key/ByteArray --iv/ByteArray:
    key_ = key
    iv_ = iv

  static from-secret suite/CipherSuite traffic-secret/ByteArray -> TrafficKeys:
    derived := derive-traffic-keys_ suite traffic-secret
    return TrafficKeys --key=derived.key --iv=derived.iv

  key -> ByteArray:
    if not key_: throw "TRAFFIC_KEYS_CLEARED"
    return key_

  /** Returns `true` when $seq_ has reached the RFC 8446 Section 5.5 rotation threshold. */
  needs-key-update -> bool:
    return seq_ >= AEAD-KEY-UPDATE-THRESHOLD

  /**
  Computes the 12-byte AEAD per-record nonce `iv XOR uint64_be(seq++)` for a
    record that we encrypt.
  */
  next-nonce -> ByteArray:
    if not iv_: throw "TRAFFIC_KEYS_CLEARED"
    if seq_ >= AEAD-HARD-SEQUENCE-LIMIT:
      throw (TlsAlertException.fatal ALERT-INTERNAL-ERROR "AEAD record limit exceeded")
    nonce := iv_.copy
    seq := seq_++
    8.repeat:
      shift := (7 - it) * 8
      nonce[4 + it] ^= (seq >> shift) & 0xff
    return nonce

  /**
  Computes the same nonce as $next-nonce for a record that the peer encrypted.

  The $AEAD-HARD-SEQUENCE-LIMIT is a limit for the sender: it keeps the
    ciphertexts of one key indistinguishable from random data. Refusing to
    decrypt further records doesn't undo that a peer exceeds it, and many peers
    never update their keys on their own. See $RecordReader.needs-key-update.
  */
  next-read-nonce -> ByteArray:
    return tls12-nonce next-sequence --explicit-nonce=null

  /**
  Returns the current 64-bit record sequence number and increments it.

  Used by TLS 1.2 record protection, where the sequence number is part of the
    additional data (RFC 5246 Section 6.2.3.3).

  TLS 1.2 has no KeyUpdate, so the TLS 1.3 limit ($AEAD-HARD-SEQUENCE-LIMIT)
    doesn't apply: it would end long-lived connections (for example MQTT
    subscriptions) after a few days. The sequence number must not wrap
    (RFC 5246 Section 6.1).
  */
  next-sequence -> int:
    if seq_ == int.MAX:
      throw (TlsAlertException.fatal ALERT-INTERNAL-ERROR "Record sequence number exhausted")
    return seq_++

  /**
  Computes the 12-byte TLS 1.2 AEAD nonce for the record with sequence number $seq.

  With an $explicit-nonce (AES-GCM, RFC 5288 Section 3) the nonce is the 4-byte
    implicit salt followed by the 8-byte explicit nonce. Without (ChaCha20-Poly1305,
    RFC 7905 Section 2) it is the 12-byte IV XORed with the sequence number.
  */
  tls12-nonce seq/int --explicit-nonce/ByteArray? -> ByteArray:
    if not iv_: throw "TRAFFIC_KEYS_CLEARED"
    if explicit-nonce:
      nonce := ByteArray 12
      nonce.replace 0 iv_
      nonce.replace 4 explicit-nonce
      return nonce
    nonce := iv_.copy
    8.repeat:
      shift := (7 - it) * 8
      nonce[4 + it] ^= (seq >> shift) & 0xff
    return nonce

  /** Zeroes and drops references to key material so GC can reclaim it. */
  clear -> none:
    if key_:
      key_.fill 0
      key_ = null
    if iv_:
      iv_.fill 0
      iv_ = null

/**
Builds the 13-byte TLS 1.2 AEAD additional data
  `seq_num || type || version || length` (RFC 5246 Section 6.2.3.3).
*/
tls12-additional-data seq/int content-type/int length/int -> ByteArray:
  aad := ByteArray 13
  BIG-ENDIAN.put-int64 aad 0 seq
  aad[8] = content-type
  BIG-ENDIAN.put-uint16 aad 9 LEGACY-VERSION-TLS12
  BIG-ENDIAN.put-uint16 aad 11 length
  return aad

/**
Decrypted record delivered by $RecordReader.read-encrypted.
*/
class DecryptedRecord:
  /** Inner TLS 1.3 content type (`22` handshake, `23` application data). */
  content-type/int
  slices_/List
  slice-index_/int := 0

  constructor .content-type .slices_:

  /** Whether there are unconsumed plaintext bytes. */
  has-more -> bool:
    for i := slice-index_; i < slices_.size; i++:
      if slices_[i] and (slices_[i] as ByteArray).size > 0: return true
    return false

  /**
  Returns the next unconsumed plaintext slice, releasing its reference for GC,
  or `null` once all slices of this record have been consumed.
  */
  next-slice -> ByteArray?:
    while slice-index_ < slices_.size:
      slice := slices_[slice-index_]
      slices_[slice-index_++] = null
      if slice and (slice as ByteArray).size > 0:
        return slice as ByteArray
    return null

  /** Joins all remaining unconsumed slices into a single $ByteArray. */
  read-all -> ByteArray:
    total := 0
    for i := slice-index_; i < slices_.size; i++:
      if slices_[i]: total += (slices_[i] as ByteArray).size
    out := ByteArray total
    offset := 0
    while true:
      slice := next-slice
      if not slice: break
      out.replace offset slice
      offset += slice.size
    return out

/**
TLS 1.3 record writer supporting plaintext handshake records and AEAD-encrypted records.
*/
class RecordWriter:
  writer_/io.Writer
  suite_/CipherSuite := ?
  write-keys_/TrafficKeys? := null
  max-plaintext-size_/int := DEFAULT-WRITE-RECORD-SIZE

  hs-cork-buf_/ByteArray? := null
  hs-cork-len_/int := 0

  // Reusable per-connection buffer holding one complete encrypted record
  // (header + ciphertext + tag), so each record is a single `writer_.write`.
  // Only as big as the biggest record so far: see $ensure-wire-buf_.
  wire-buf_/ByteArray? := null

  // TLS 1.2 record protection: `null` for TLS 1.3, otherwise the size of the
  // explicit per-record nonce (8 for AES-GCM, 0 for ChaCha20-Poly1305).
  tls12-explicit-nonce-size_/int? := null

  constructor .writer_ .suite_ --max-plaintext-size/int=DEFAULT-WRITE-RECORD-SIZE:
    max-plaintext-size_ = clamp-record-size_ max-plaintext-size

  /** Updates the cipher suite before encrypted keys are installed. */
  set-suite suite/CipherSuite -> none:
    suite_ = suite

  /** Updates the local preferred outgoing plaintext chunk size (clamped to `[63, 16384]`). */
  set-max-plaintext-size size/int -> none:
    max-plaintext-size_ = clamp-record-size_ size

  /** Installs or rotates AEAD write keys (resets sequence number to 0). */
  set-write-keys keys/TrafficKeys -> none:
    if write-keys_: write-keys_.clear
    write-keys_ = keys

  /**
  Installs TLS 1.2 AEAD write keys (after sending `ChangeCipherSpec`).

  From now on records carry their real content type in the header, and
    $explicit-nonce-size bytes of explicit nonce precede the ciphertext.
  */
  set-tls12-write-keys keys/TrafficKeys --explicit-nonce-size/int -> none:
    set-write-keys keys
    tls12-explicit-nonce-size_ = explicit-nonce-size

  /**
  Applies a peer's TLS 1.2 plaintext size limit (from `record_size_limit` or
    `max_fragment_length`). Unlike in TLS 1.3 there is no inner content type.
  */
  apply-tls12-plaintext-limit limit/int -> none:
    max-plaintext-size_ = min max-plaintext-size_ limit

  /** Returns `true` once encrypted record writing is active. */
  is-encrypted -> bool:
    return write-keys_ != null

  /** Returns `true` when the active write key should be rotated via `KeyUpdate`. */
  needs-key-update -> bool:
    // TLS 1.2 has no KeyUpdate.
    return write-keys_ != null and tls12-explicit-nonce-size_ == null and write-keys_.needs-key-update

  /**
  Applies a peer's RFC 8449 `record_size_limit`.
  Because TLS 1.3 counts the 1-byte inner content type inside the limit,
  outgoing plaintext chunks are clamped to `min max-plaintext-size (limit - 1)`.
  */
  apply-peer-record-size-limit limit/int -> none:
    if limit < 64:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "record_size_limit < 64")
    max-plaintext-size_ = min max-plaintext-size_ (limit - 1)

  /** Writes an unencrypted TLS 1.3 handshake record (type 22, version 0x0303). */
  write-plaintext-handshake data/io.Data from/int=0 to/int=data.byte-size -> none:
    List.chunk-up from to MAX-PLAINTEXT-SIZE: | c-from c-to c-len |
      header := #[RECORD-TYPE-HANDSHAKE, 3, 3, (c-len >> 8) & 0xff, c-len & 0xff]
      writer_.write header
      writer_.write data c-from c-to

  /** Writes a dummy middlebox-compatibility ChangeCipherSpec record (RFC 8446 Appendix D.4). */
  write-change-cipher-spec -> none:
    writer_.write #[RECORD-TYPE-CHANGE-CIPHER-SPEC, 3, 3, 0, 1, 1]

  /** Writes an unencrypted 2-byte TLS alert record. */
  write-plaintext-alert level/int description/int -> none:
    writer_.write #[RECORD-TYPE-ALERT, 3, 3, 0, 2, level, description]

  /**
  Writes an alert using encrypted records if write keys are active, otherwise plaintext.
  */
  write-alert level/int description/int -> none:
    if write-keys_:
      write-encrypted #[level, description] --content-type=RECORD-TYPE-ALERT
    else:
      write-plaintext-alert level description

  /**
  Coalesces outgoing encrypted handshake flight bytes into `<= 1024` B records
  to reduce packet and AEAD overhead during the server handshake flight.
  */
  write-handshake-flight data/io.Data from/int=0 to/int=data.byte-size -> none:
    if to <= from: return
    cap := min max-plaintext-size_ HS-CORK-SIZE_
    if not hs-cork-buf_:
      hs-cork-buf_ = ByteArray cap
    pos := from
    while pos < to:
      space := cap - hs-cork-len_
      take := min space (to - pos)
      data.write-to-byte-array hs-cork-buf_ --at=hs-cork-len_ pos (pos + take)
      hs-cork-len_ += take
      pos += take
      if hs-cork-len_ == cap:
        write-encrypted hs-cork-buf_ 0 hs-cork-len_ --content-type=RECORD-TYPE-HANDSHAKE
        hs-cork-len_ = 0

  /** Flushes any buffered handshake flight bytes and zeroes the temporary cork buffer. */
  flush-handshake-flight -> none:
    if hs-cork-buf_:
      try:
        if hs-cork-len_ > 0:
          write-encrypted hs-cork-buf_ 0 hs-cork-len_ --content-type=RECORD-TYPE-HANDSHAKE
      finally:
        hs-cork-buf_.fill 0
        hs-cork-buf_ = null
        hs-cork-len_ = 0
        // Handshake records are bigger than those of many applications.
        wire-buf_ = null

  /**
  Encrypts and writes $data[from..to] as one or more TLSInnerPlaintext records
  with inner $content-type.
  */
  write-encrypted
      data/io.Data
      from/int=0
      to/int=data.byte-size
      --content-type/int=RECORD-TYPE-APPLICATION-DATA -> int:
    keys := write-keys_
    if not keys: throw "WRITE_KEYS_NOT_SET"
    if to == from: return 0
    if tls12-explicit-nonce-size_ != null:
      return write-encrypted-tls12_ keys data from to --content-type=content-type

    List.chunk-up from to max-plaintext-size_: | r-from r-to r-len |
      inner-len := r-len + 1
      wire-len := inner-len + suite_.tag-size
      total := RECORD-HEADER-SIZE + wire-len
      wire := ensure-wire-buf_ total --max=(RECORD-HEADER-SIZE + max-plaintext-size_ + 1 + suite_.tag-size)
      wire[0] = RECORD-TYPE-APPLICATION-DATA
      BIG-ENDIAN.put-uint16 wire 1 LEGACY-VERSION-TLS12
      BIG-ENDIAN.put-uint16 wire 3 wire-len
      nonce := keys.next-nonce
      encryptor := suite_.new-encryptor keys.key nonce
      try:
        encryptor.start --authenticated-data=wire[..RECORD-HEADER-SIZE]
        offset := RECORD-HEADER-SIZE
        List.chunk-up r-from r-to AEAD-CHUNK-SIZE_: | c-from c-to c-len |
          is-last := c-to == r-to
          // Aead_.add consumes (and later reuses) the passed buffer, so give
          // it a disposable chunk rather than a view of the wire buffer.
          chunk := ByteArray (is-last ? c-len + 1 : c-len)
          data.write-to-byte-array chunk --at=0 c-from c-to
          if is-last: chunk[c-len] = content-type
          ct := encryptor.add chunk
          wire.replace offset ct
          offset += ct.size
          if is-last:
            tail := encryptor.finish
            wire.replace offset tail
            offset += tail.size
          else:
            yield
        if offset != total: throw "INTERNAL_ERROR: AEAD output size mismatch"
      finally:
        encryptor.close
      writer_.write wire 0 total
    return to - from

  write-encrypted-tls12_ keys/TrafficKeys data/io.Data from/int to/int --content-type/int -> int:
    explicit-size := tls12-explicit-nonce-size_ as int
    List.chunk-up from to max-plaintext-size_: | r-from r-to r-len |
      wire-len := explicit-size + r-len + suite_.tag-size
      total := RECORD-HEADER-SIZE + wire-len
      wire := ensure-wire-buf_ total --max=(RECORD-HEADER-SIZE + explicit-size + max-plaintext-size_ + suite_.tag-size)
      wire[0] = content-type
      BIG-ENDIAN.put-uint16 wire 1 LEGACY-VERSION-TLS12
      BIG-ENDIAN.put-uint16 wire 3 wire-len
      seq := keys.next-sequence
      explicit/ByteArray? := null
      if explicit-size > 0:
        // The sequence number is a unique, never repeating explicit nonce.
        explicit = ByteArray explicit-size
        BIG-ENDIAN.put-int64 explicit 0 seq
        wire.replace RECORD-HEADER-SIZE explicit
      nonce := keys.tls12-nonce seq --explicit-nonce=explicit
      encryptor := suite_.new-encryptor keys.key nonce
      try:
        encryptor.start --authenticated-data=(tls12-additional-data seq content-type r-len)
        offset := RECORD-HEADER-SIZE + explicit-size
        List.chunk-up r-from r-to AEAD-CHUNK-SIZE_: | c-from c-to c-len |
          chunk := ByteArray c-len
          data.write-to-byte-array chunk --at=0 c-from c-to
          ct := encryptor.add chunk
          wire.replace offset ct
          offset += ct.size
          if c-to != r-to: yield
        tail := encryptor.finish
        wire.replace offset tail
        offset += tail.size
        if offset != total: throw "INTERNAL_ERROR: AEAD output size mismatch"
      finally:
        encryptor.close
      writer_.write wire 0 total
    return to - from

  /**
  Returns a wire buffer of at least $size bytes, where $max is the size of the
    biggest possible record.

  Many connections only send small messages, so the buffer grows with the
    records instead of having the maximum size from the start.
  */
  ensure-wire-buf_ size/int --max/int -> ByteArray:
    buffer := wire-buf_
    if not buffer or buffer.size < size:
      wire-buf_ = null  // Lets the garbage collector free it for the bigger one.
      buffer = ByteArray (min max (round-up size WIRE-BUF-GRANULARITY_))
      wire-buf_ = buffer
    return buffer

  /** Clears retained traffic keys, the wire buffer, and any handshake cork buffer. */
  close -> none:
    if wire-buf_:
      wire-buf_.fill 0
      wire-buf_ = null
    if hs-cork-buf_:
      hs-cork-buf_.fill 0
      hs-cork-buf_ = null
      hs-cork-len_ = 0
    if write-keys_:
      write-keys_.clear
      write-keys_ = null

  static clamp-record-size_ value/int -> int:
    if value < 63: return 63
    if value > MAX-PLAINTEXT-SIZE: return MAX-PLAINTEXT-SIZE
    return value

/**
TLS 1.3 record reader supporting streaming plaintext `ClientHello` reads and
tag-verified AEAD decryption with zero persistent payload buffering when idle.
*/
class RecordReader:
  reader_/io.Reader
  suite_/CipherSuite := ?
  read-keys_/TrafficKeys? := null
  allow-ccs/bool := false
  allow-plaintext-alerts/bool := false
  require-close-notify/bool := true
  local-record-size-limit_/int? := null
  local-max-fragment-length_/int? := null
  /**
  Whether warning alerts (other than `close_notify`) are ignored.

  TLS 1.2 peers may send warnings (for example `unrecognized_name`) and
    continue. In TLS 1.3 all alerts except `close_notify` and `user_canceled`
    are fatal (RFC 8446 Section 6.2).
  */
  ignore-warning-alerts/bool := false

  plaintext-hs-remaining_/int := 0
  // The encrypted handshake record that $read-encrypted-handshake-slice returns piece by piece.
  handshake-record_/DecryptedRecord? := null
  // Whether application data is an error, even if it is empty.
  in-handshake_/bool := false
  peer-closed_/bool := false
  // See $RecordWriter.tls12-explicit-nonce-size_.
  tls12-explicit-nonce-size_/int? := null
  ccs-count_/int := 0
  control-record-count_/int := 0
  // Whether $read-encrypted waits for a record of which it hasn't consumed anything yet.
  waiting-for-record_/bool := false

  constructor .reader_ .suite_ --.require-close-notify=true:

  /** Updates the cipher suite before encrypted keys are installed. */
  set-suite suite/CipherSuite -> none:
    suite_ = suite

  /** Installs or rotates AEAD read keys (resets sequence number to 0). */
  set-read-keys keys/TrafficKeys -> none:
    if read-keys_: read-keys_.clear
    read-keys_ = keys

  /**
  Installs TLS 1.2 AEAD read keys (after receiving `ChangeCipherSpec`).

  See $RecordWriter.set-tls12-write-keys.
  */
  set-tls12-read-keys keys/TrafficKeys --explicit-nonce-size/int -> none:
    set-read-keys keys
    tls12-explicit-nonce-size_ = explicit-nonce-size

  /**
  Returns `true` when the peer has used its key for so many records that it
    should be asked for a `KeyUpdate`.
  */
  needs-key-update -> bool:
    // TLS 1.2 has no KeyUpdate.
    return read-keys_ != null and tls12-explicit-nonce-size_ == null and read-keys_.needs-key-update

  /** Enforces RFC 8449 `record_size_limit` on decrypted incoming records. */
  set-local-record-size-limit limit/int -> none:
    local-record-size-limit_ = limit

  /**
  Enforces a negotiated RFC 6066 `max_fragment_length` of $size plaintext bytes
    (excluding the inner content type and padding) on incoming records.
  */
  set-local-max-fragment-length size/int -> none:
    local-max-fragment-length_ = size

  /** Returns `true` if the peer sent `close_notify`. */
  is-peer-closed -> bool:
    return peer-closed_

  /**
  Whether an interrupted $read-encrypted can simply be called again.

  This is the case if it was interrupted (by a timeout or by canceling the
    task) before it consumed any byte of a record. After that, the already
    consumed part of the record is lost, and the stream can't be decrypted
    anymore.
  */
  is-resumable -> bool:
    return waiting-for-record_

  /** Tracks consecutive non-payload control records and aborts floods. */
  note-control-record -> none:
    control-record-count_++
    if control-record-count_ > MAX-CONTROL-RECORDS_:
      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Too many consecutive control records")

  /** Resets the consecutive control-record counter when application data arrives. */
  reset-control-record-count -> none:
    control-record-count_ = 0

  /**
  Streams the next raw bytes of a plaintext handshake message (type 22) without
  buffering the whole `ClientHello`. Ignores up to 2 dummy `ChangeCipherSpec`
  records when $allow-ccs is `true`. Returns `null` on clean EOF.
  */
  read-plaintext-handshake-chunk -> ByteArray?:
    if peer-closed_: return null
    while plaintext-hs-remaining_ == 0:
      if not reader_.try-ensure-buffered 1:
        return null
      if not reader_.try-ensure-buffered RECORD-HEADER-SIZE:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated TLS record header")
      header := reader_.read-bytes RECORD-HEADER-SIZE
      record-type := header[0]
      version := BIG-ENDIAN.uint16 header 1
      length := BIG-ENDIAN.uint16 header 3

      if record-type == RECORD-TYPE-CHANGE-CIPHER-SPEC:
        ccs-count_++
        if not allow-ccs or ccs-count_ > MAX-CCS-RECORDS_:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected ChangeCipherSpec")
        if version != LEGACY-VERSION-TLS12 or length != 1:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Malformed ChangeCipherSpec")
        if not reader_.try-ensure-buffered 1:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated ChangeCipherSpec")
        ccs-byte := reader_.read-byte
        if ccs-byte != 1:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid ChangeCipherSpec payload")
        continue

      if record-type == RECORD-TYPE-ALERT:
        if length != 2 or not reader_.try-ensure-buffered 2:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Malformed alert record")
        alert-bytes := reader_.read-bytes 2
        if handle-alert_ alert-bytes[0] alert-bytes[1]:
          return null
        note-control-record
        continue

      if record-type != RECORD-TYPE-HANDSHAKE:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected handshake record, got $record-type")
      if version != LEGACY-VERSION-TLS10 and version != LEGACY-VERSION-TLS12:
        throw (TlsAlertException.fatal ALERT-PROTOCOL-VERSION "Unsupported record version $version")
      if length == 0 or length > MAX-PLAINTEXT-SIZE:
        throw (TlsAlertException.fatal ALERT-RECORD-OVERFLOW "Invalid plaintext handshake record length $length")
      plaintext-hs-remaining_ = length

    chunk := reader_.read --max-size=plaintext-hs-remaining_
    if not chunk:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Unexpected EOF inside handshake record")
    plaintext-hs-remaining_ -= chunk.size
    return chunk

  /**
  Reads the peer's TLS 1.2 `ChangeCipherSpec` record.

  Plaintext alerts before it are processed (fatal alerts throw). Any other
    record, or remaining bytes of a plaintext handshake record, are an error.
  */
  read-tls12-change-cipher-spec -> none:
    if plaintext-hs-remaining_ != 0:
      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Handshake data before ChangeCipherSpec")
    while true:
      if not reader_.try-ensure-buffered RECORD-HEADER-SIZE:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Unexpected EOF before ChangeCipherSpec")
      header := reader_.read-bytes RECORD-HEADER-SIZE
      record-type := header[0]
      version := BIG-ENDIAN.uint16 header 1
      length := BIG-ENDIAN.uint16 header 3
      if version != LEGACY-VERSION-TLS12:
        throw (TlsAlertException.fatal ALERT-PROTOCOL-VERSION "Unexpected record version $version")
      if record-type == RECORD-TYPE-ALERT:
        if length != 2 or not reader_.try-ensure-buffered 2:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Malformed alert record")
        alert-bytes := reader_.read-bytes 2
        if handle-alert_ alert-bytes[0] alert-bytes[1]:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "close_notify before ChangeCipherSpec")
        note-control-record
        continue
      if record-type != RECORD-TYPE-CHANGE-CIPHER-SPEC:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected ChangeCipherSpec, got $record-type")
      if length != 1 or not reader_.try-ensure-buffered 1:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Malformed ChangeCipherSpec")
      if reader_.read-byte != 1:
        throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid ChangeCipherSpec payload")
      return

  /**
  Returns `true` if bytes remain inside the current plaintext handshake record.
  */
  has-buffered-plaintext-handshake -> bool:
    return plaintext-hs-remaining_ > 0

  /**
  Returns the next piece of the peer's encrypted handshake flight, or `null` on
    an authenticated `close_notify`.

  Must only be used until the peer's `Finished` message: any application data
    is an error.
  */
  read-encrypted-handshake-slice -> ByteArray?:
    if not handshake-record_:
      in-handshake_ = true
      record := read-encrypted
      in-handshake_ = false
      if not record: return null
      if record.content-type != RECORD-TYPE-HANDSHAKE:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected encrypted handshake record, got $record.content-type")
      handshake-record_ = record
    slice := handshake-record_.next-slice
    if not handshake-record_.has-more: handshake-record_ = null
    return slice

  /**
  Returns `true` if bytes remain inside the current encrypted handshake record.
  */
  has-buffered-encrypted-handshake -> bool:
    return handshake-record_ != null

  /**
  Reads and authenticates the next encrypted TLS 1.3 record, stripping inner
  padding and handling TLS alerts. Returns `null` on authenticated `close_notify`.
  */
  read-encrypted -> DecryptedRecord?:
    if peer-closed_: return null
    keys := read-keys_
    if not keys: throw "READ_KEYS_NOT_SET"
    if tls12-explicit-nonce-size_ != null: return read-encrypted-tls12_ keys

    while true:
      waiting-for-record_ = true
      if not reader_.try-ensure-buffered 1:
        if peer-closed_ or not require-close-notify:
          return null
        throw io.Reader.UNEXPECTED-END-OF-READER
      if not reader_.try-ensure-buffered RECORD-HEADER-SIZE:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated TLS record header")
      waiting-for-record_ = false
      header := reader_.read-bytes RECORD-HEADER-SIZE
      record-type := header[0]
      version := BIG-ENDIAN.uint16 header 1
      wire-len := BIG-ENDIAN.uint16 header 3

      if record-type == RECORD-TYPE-CHANGE-CIPHER-SPEC:
        ccs-count_++
        if not allow-ccs or ccs-count_ > MAX-CCS-RECORDS_:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected ChangeCipherSpec")
        if version != LEGACY-VERSION-TLS12 or wire-len != 1:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Malformed ChangeCipherSpec")
        if not reader_.try-ensure-buffered 1:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated ChangeCipherSpec")
        ccs-byte := reader_.read-byte
        if ccs-byte != 1:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Invalid ChangeCipherSpec payload")
        continue

      if record-type == RECORD-TYPE-ALERT:
        if not allow-plaintext-alerts:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unencrypted alert in encrypted session")
        if wire-len != 2 or not reader_.try-ensure-buffered 2:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Malformed alert record")
        alert-bytes := reader_.read-bytes 2
        // Reject unauthenticated close_notify or warning alerts during encrypted handshake.
        if alert-bytes[0] != ALERT-LEVEL-FATAL or alert-bytes[1] == ALERT-CLOSE-NOTIFY:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Invalid unencrypted handshake alert")
        handle-alert_ alert-bytes[0] alert-bytes[1]
        continue

      if record-type != RECORD-TYPE-APPLICATION-DATA:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected encrypted record, got $record-type")
      // RFC 8446 Section 5.1: legacy_record_version MUST be ignored for all
      // records other than an initial ClientHello. It is authenticated as AAD.
      if wire-len < suite_.tag-size + 1:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Encrypted record shorter than tag + content type")
      if wire-len > MAX-CIPHERTEXT-SIZE:
        throw (TlsAlertException.fatal ALERT-RECORD-OVERFLOW "Encrypted record exceeds 2^14 + 256")
      if local-record-size-limit_ and wire-len > local-record-size-limit_ + suite_.tag-size:
        throw (TlsAlertException.fatal ALERT-RECORD-OVERFLOW "Encrypted record exceeds local record_size_limit")
      if local-max-fragment-length_ and wire-len > local-max-fragment-length_ + 1 + MFL-PADDING-SLACK_ + suite_.tag-size:
        throw (TlsAlertException.fatal ALERT-RECORD-OVERFLOW "Encrypted record exceeds max_fragment_length")

      ciphertext-len := wire-len - suite_.tag-size
      nonce := keys.next-read-nonce
      decryptor := suite_.new-decryptor keys.key nonce
      slices := []
      try:
        decryptor.start --authenticated-data=header
        remaining := ciphertext-len
        while remaining > 0:
          encrypted := reader_.read --max-size=remaining
          if not encrypted:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Unexpected EOF inside encrypted record")
          remaining -= encrypted.size
          // The reader has handed over these bytes, so the decryptor may
          // reuse them: it writes the plaintext of the next chunk into them
          // (only within the slice, if the next chunk fits). This saves a
          // copy of every received byte.
          plain := decryptor.add encrypted
          if plain.size > 0: slices.add plain
        if not reader_.try-ensure-buffered suite_.tag-size:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated AEAD tag")
        tag := reader_.read-bytes suite_.tag-size
        tail/ByteArray? := null
        err := catch --unwind=(: it != "INVALID_SIGNATURE" and it != "UNKNOWN_ERROR"):
          tail = decryptor.verify tag
        if err:
          throw (TlsAlertException.fatal ALERT-BAD-RECORD-MAC "AEAD tag verification failed ($err)")
        if tail and tail.size > 0:
          slices.add tail
      finally:
        decryptor.close

      inner-size := 0
      slices.do: inner-size += (it as ByteArray).size
      if inner-size == 0:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Empty inner plaintext")
      if local-record-size-limit_ and inner-size > local-record-size-limit_:
        throw (TlsAlertException.fatal ALERT-RECORD-OVERFLOW "Record exceeds local record_size_limit")

      inner-type := strip-inner-type-and-padding_ slices
      if local-max-fragment-length_:
        content-size := 0
        slices.do: content-size += (it as ByteArray).size
        if content-size > local-max-fragment-length_:
          throw (TlsAlertException.fatal ALERT-RECORD-OVERFLOW "Record exceeds max_fragment_length")
      if inner-type == RECORD-TYPE-ALERT:
        alert-payload := join-slices_ slices
        if alert-payload.size != 2:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid encrypted alert payload")
        if handle-alert_ alert-payload[0] alert-payload[1]:
          return null
        note-control-record
        continue

      if inner-type == RECORD-TYPE-HANDSHAKE:
        if slices.is-empty:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Empty inner handshake record")
        return DecryptedRecord inner-type slices

      if inner-type == RECORD-TYPE-APPLICATION-DATA:
        if slices.is-empty and not in-handshake_:
          note-control-record
          continue
        return DecryptedRecord inner-type slices

      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Invalid inner content type $inner-type")

  read-encrypted-tls12_ keys/TrafficKeys -> DecryptedRecord?:
    explicit-size := tls12-explicit-nonce-size_ as int
    tag-size := suite_.tag-size
    while true:
      waiting-for-record_ = true
      if not reader_.try-ensure-buffered 1:
        if peer-closed_ or not require-close-notify:
          return null
        throw io.Reader.UNEXPECTED-END-OF-READER
      if not reader_.try-ensure-buffered RECORD-HEADER-SIZE:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated TLS record header")
      waiting-for-record_ = false
      header := reader_.read-bytes RECORD-HEADER-SIZE
      record-type := header[0]
      version := BIG-ENDIAN.uint16 header 1
      wire-len := BIG-ENDIAN.uint16 header 3

      if record-type != RECORD-TYPE-APPLICATION-DATA
          and record-type != RECORD-TYPE-HANDSHAKE
          and record-type != RECORD-TYPE-ALERT:
        // This includes ChangeCipherSpec: renegotiation is not supported.
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected record type $record-type")
      if version != LEGACY-VERSION-TLS12:
        throw (TlsAlertException.fatal ALERT-PROTOCOL-VERSION "Unexpected record version $version")
      if wire-len < explicit-size + tag-size:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Encrypted record shorter than nonce + tag")
      plaintext-len := wire-len - explicit-size - tag-size
      // RFC 5246 Section 6.2.3: at most 2^14 + 2048 bytes of ciphertext;
      // AEAD ciphers do not expand, so the plaintext limit of 2^14 applies.
      if plaintext-len > MAX-PLAINTEXT-SIZE:
        throw (TlsAlertException.fatal ALERT-RECORD-OVERFLOW "Encrypted record exceeds 2^14 bytes of plaintext")
      if local-record-size-limit_ and plaintext-len > local-record-size-limit_:
        throw (TlsAlertException.fatal ALERT-RECORD-OVERFLOW "Record exceeds local record_size_limit")
      if local-max-fragment-length_ and plaintext-len > local-max-fragment-length_:
        throw (TlsAlertException.fatal ALERT-RECORD-OVERFLOW "Record exceeds max_fragment_length")

      seq := keys.next-sequence
      explicit/ByteArray? := null
      if explicit-size > 0:
        if not reader_.try-ensure-buffered explicit-size:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated explicit nonce")
        explicit = reader_.read-bytes explicit-size
      nonce := keys.tls12-nonce seq --explicit-nonce=explicit
      decryptor := suite_.new-decryptor keys.key nonce
      slices := []
      try:
        decryptor.start --authenticated-data=(tls12-additional-data seq record-type plaintext-len)
        remaining := plaintext-len
        while remaining > 0:
          encrypted := reader_.read --max-size=remaining
          if not encrypted:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Unexpected EOF inside encrypted record")
          remaining -= encrypted.size
          // See $read-encrypted: the decryptor may reuse the bytes.
          plain := decryptor.add encrypted
          if plain.size > 0: slices.add plain
        if not reader_.try-ensure-buffered tag-size:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated AEAD tag")
        tag := reader_.read-bytes tag-size
        tail/ByteArray? := null
        err := catch --unwind=(: it != "INVALID_SIGNATURE" and it != "UNKNOWN_ERROR"):
          tail = decryptor.verify tag
        if err:
          throw (TlsAlertException.fatal ALERT-BAD-RECORD-MAC "AEAD tag verification failed ($err)")
        if tail and tail.size > 0:
          slices.add tail
      finally:
        decryptor.close

      if record-type == RECORD-TYPE-ALERT:
        alert-payload := join-slices_ slices
        if alert-payload.size != 2:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid encrypted alert payload")
        if handle-alert_ alert-payload[0] alert-payload[1]:
          return null
        note-control-record
        continue

      if slices.is-empty:
        if record-type == RECORD-TYPE-HANDSHAKE:
          // RFC 5246 Section 6.2.1: no zero-length handshake fragments.
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Empty handshake record")
        if not in-handshake_:
          note-control-record
          continue
      return DecryptedRecord record-type slices

  /** Clears retained traffic keys. */
  close -> none:
    handshake-record_ = null
    if read-keys_:
      read-keys_.clear
      read-keys_ = null

  /**
  Processes a 2-byte alert. Returns `true` on `close_notify` EOF, `false` on
  ignorable warning (`user_canceled`), or throws `TlsAlertException` on fatal alert.
  */
  handle-alert_ level/int description/int -> bool:
    if description == ALERT-CLOSE-NOTIFY:
      peer-closed_ = true
      return true
    if level == ALERT-LEVEL-WARNING and description == ALERT-USER-CANCELED:
      return false
    if level == ALERT-LEVEL-WARNING and ignore-warning-alerts:
      return false
    throw (TlsAlertException
        --level=level
        --description=description
        --message="Received TLS alert $description"
        --from-peer=true)

  /**
  Strips trailing `0x00` padding and the 1-byte inner content type from $slices
  per RFC 8446 Section 5.4, returning the inner content type.
  */
  static strip-inner-type-and-padding_ slices/List -> int:
    for i := slices.size - 1; i >= 0; i--:
      slice := slices[i] as ByteArray
      for j := slice.size - 1; j >= 0; j--:
        b := slice[j]
        if b != 0:
          if j == 0:
            slices.resize i
          else:
            slices[i] = slice[..j]
            slices.resize (i + 1)
          return b
    throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Record has no inner content type")

join-slices_ slices/List -> ByteArray:
  total := 0
  slices.do: total += (it as ByteArray).size
  out := ByteArray total
  offset := 0
  slices.do:
    b := it as ByteArray
    out.replace offset b
    offset += b.size
  return out

/** Deadline for best-effort alert writes (`close_notify` and fatal alerts). */
ALERT-WRITE-TIMEOUT ::= Duration --s=2

/**
Writes an alert via $writer, giving up silently after $ALERT-WRITE-TIMEOUT or
  on any write error (for example when the peer stopped reading).
*/
write-alert-best-effort writer/RecordWriter level/int description/int -> none:
  catch:
    with-timeout ALERT-WRITE-TIMEOUT:
      writer.write-alert level description
