// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import io
import io show BIG-ENDIAN

import .alert
import .cipher-suite
import .key-schedule

/** TLS record outer content types. */
RECORD-TYPE-CHANGE-CIPHER-SPEC ::= 20
RECORD-TYPE-ALERT ::= 21
RECORD-TYPE-HANDSHAKE ::= 22
RECORD-TYPE-APPLICATION-DATA ::= 23

/** TLS legacy record protocol versions accepted in plaintext ClientHello headers. */
LEGACY-VERSION-TLS10 ::= 0x0301
LEGACY-VERSION-TLS12 ::= 0x0303

/** Maximum TLS 1.3 record plaintext length (RFC 8446 Section 5.1). */
MAX-PLAINTEXT-SIZE ::= 16384
/** Maximum TLS 1.3 AEAD ciphertext payload length (`2^14 + 256`, RFC 8446 Section 5.2). */
MAX-CIPHERTEXT-SIZE ::= 16384 + 256
/** Default outgoing plaintext chunk per TLS record on embedded targets. */
DEFAULT-WRITE-RECORD-SIZE ::= 2048
/** Chunk size per `Aead_.add` call to keep transient heap small. */
AEAD-CHUNK-SIZE_ ::= 512
/** 5-byte TLS record header size. */
RECORD-HEADER-SIZE ::= 5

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
    derived := (KeySchedule suite).derive-traffic-keys traffic-secret
    return TrafficKeys --key=derived.key --iv=derived.iv

  key -> ByteArray:
    if not key_: throw "TRAFFIC_KEYS_CLEARED"
    return key_

  /**
  Computes the 12-byte AEAD per-record nonce `iv XOR uint64_be(seq++)`.
  */
  next-nonce -> ByteArray:
    if not iv_: throw "TRAFFIC_KEYS_CLEARED"
    if seq_ < 0: throw (TlsAlertException.fatal ALERT-INTERNAL-ERROR "Record sequence overflow")
    nonce := iv_.copy
    seq := seq_++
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
Decrypted TLS 1.3 record delivered by $RecordReader.read-encrypted.
*/
class DecryptedRecord:
  /** Inner TLS 1.3 content type (`22` handshake, `23` application data). */
  content-type/int
  slices_/List
  slice-index_/int := 0

  constructor .content-type .slices_:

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
  suite_/CipherSuite
  write-keys_/TrafficKeys? := null
  max-plaintext-size_/int := DEFAULT-WRITE-RECORD-SIZE

  constructor .writer_ .suite_ --max-plaintext-size/int=DEFAULT-WRITE-RECORD-SIZE:
    max-plaintext-size_ = clamp-record-size_ max-plaintext-size

  /** Installs or rotates AEAD write keys (resets sequence number to 0). */
  set-write-keys keys/TrafficKeys -> none:
    if write-keys_: write-keys_.clear
    write-keys_ = keys

  /** Returns `true` once encrypted record writing is active. */
  is-encrypted -> bool:
    return write-keys_ != null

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

    List.chunk-up from to max-plaintext-size_: | r-from r-to r-len |
      inner-len := r-len + 1
      wire-len := inner-len + suite_.tag-size
      header := #[RECORD-TYPE-APPLICATION-DATA, 3, 3, (wire-len >> 8) & 0xff, wire-len & 0xff]
      nonce := keys.next-nonce
      encryptor := suite_.new-encryptor keys.key nonce
      try:
        encryptor.start --authenticated-data=header
        first := true
        List.chunk-up r-from r-to AEAD-CHUNK-SIZE_: | c-from c-to c-len |
          is-first := first
          first = false
          is-last := c-to == r-to

          // Copy into a fresh disposable ByteArray because Aead_.add retains
          // and mutates the passed buffer internally.
          chunk := ByteArray (is-last ? c-len + 1 : c-len)
          data.write-to-byte-array chunk --at=0 c-from c-to
          if is-last: chunk[c-len] = content-type

          ct := encryptor.add chunk
          if is-last:
            tail := encryptor.finish
            wire-chunk := is-first
                ? (join-three_ header ct tail)
                : (join-two_ ct tail)
            writer_.write wire-chunk
          else:
            if is-first:
              writer_.write (join-two_ header ct)
            else if ct.size > 0:
              writer_.write ct
            yield
      finally:
        encryptor.close
    return to - from

  /** Clears retained traffic keys. */
  close -> none:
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
  suite_/CipherSuite
  read-keys_/TrafficKeys? := null
  allow-ccs/bool := false
  local-record-size-limit_/int? := null

  plaintext-hs-remaining_/int := 0
  peer-closed_/bool := false

  constructor .reader_ .suite_:

  /** Installs or rotates AEAD read keys (resets sequence number to 0). */
  set-read-keys keys/TrafficKeys -> none:
    if read-keys_: read-keys_.clear
    read-keys_ = keys

  /** Enforces RFC 8449 `record_size_limit` on decrypted incoming records. */
  set-local-record-size-limit limit/int -> none:
    local-record-size-limit_ = limit

  /** Returns `true` if the peer sent `close_notify`. */
  is-peer-closed -> bool:
    return peer-closed_

  /**
  Streams the next raw bytes of a plaintext handshake message (type 22) without
  buffering the whole `ClientHello`. Ignores dummy `ChangeCipherSpec` records
  when $allow-ccs is `true`. Returns `null` on clean EOF.
  */
  read-plaintext-handshake-chunk -> ByteArray?:
    if peer-closed_: return null
    while plaintext-hs-remaining_ == 0:
      if not reader_.try-ensure-buffered RECORD-HEADER-SIZE:
        return null
      header := reader_.read-bytes RECORD-HEADER-SIZE
      record-type := header[0]
      version := BIG-ENDIAN.uint16 header 1
      length := BIG-ENDIAN.uint16 header 3

      if record-type == RECORD-TYPE-CHANGE-CIPHER-SPEC:
        if not allow-ccs:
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
        handle-alert_ alert-bytes[0] alert-bytes[1]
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
  Returns `true` if bytes remain inside the current plaintext handshake record.
  */
  has-buffered-plaintext-handshake -> bool:
    return plaintext-hs-remaining_ > 0

  /**
  Reads and authenticates the next encrypted TLS 1.3 record, stripping inner
  padding and handling TLS alerts. Returns `null` on EOF or `close_notify`.
  */
  read-encrypted -> DecryptedRecord?:
    if peer-closed_: return null
    keys := read-keys_
    if not keys: throw "READ_KEYS_NOT_SET"

    while true:
      if not reader_.try-ensure-buffered RECORD-HEADER-SIZE:
        return null
      header := reader_.read-bytes RECORD-HEADER-SIZE
      record-type := header[0]
      version := BIG-ENDIAN.uint16 header 1
      wire-len := BIG-ENDIAN.uint16 header 3

      if record-type == RECORD-TYPE-CHANGE-CIPHER-SPEC:
        if not allow-ccs:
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
        if wire-len != 2 or not reader_.try-ensure-buffered 2:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Malformed alert record")
        alert-bytes := reader_.read-bytes 2
        if alert-bytes[1] == ALERT-CLOSE-NOTIFY:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unencrypted close_notify")
        handle-alert_ alert-bytes[0] alert-bytes[1]
        continue

      if record-type != RECORD-TYPE-APPLICATION-DATA:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected encrypted record, got $record-type")
      if version != LEGACY-VERSION-TLS12:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid TLS 1.3 outer record version")
      if wire-len < suite_.tag-size + 1:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Encrypted record shorter than tag + content type")
      if wire-len > MAX-CIPHERTEXT-SIZE:
        throw (TlsAlertException.fatal ALERT-RECORD-OVERFLOW "Encrypted record exceeds 2^14 + 256")

      ciphertext-len := wire-len - suite_.tag-size
      nonce := keys.next-nonce
      decryptor := suite_.new-decryptor keys.key nonce
      slices := []
      try:
        decryptor.start --authenticated-data=header
        remaining := ciphertext-len
        while remaining > 0:
          encrypted := reader_.read --max-size=(min remaining AEAD-CHUNK-SIZE_)
          if not encrypted:
            throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Unexpected EOF inside encrypted record")
          remaining -= encrypted.size
          // Copy slice before passing to Aead_.add so internal buffer reuse
          // never mutates io.Reader's buffered ByteArray.
          plain := decryptor.add encrypted.copy
          if plain.size > 0: slices.add plain
        if not reader_.try-ensure-buffered suite_.tag-size:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated AEAD tag")
        tag := reader_.read-bytes suite_.tag-size
        tail := null
        e := catch:
          tail = decryptor.verify tag
        if e:
          throw (TlsAlertException.fatal ALERT-BAD-RECORD-MAC "AEAD tag verification failed ($e)")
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
      if inner-type == RECORD-TYPE-ALERT:
        alert-payload := join-slices_ slices
        if alert-payload.size != 2:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid encrypted alert payload")
        if handle-alert_ alert-payload[0] alert-payload[1]:
          return null
        continue

      if inner-type != RECORD-TYPE-HANDSHAKE and inner-type != RECORD-TYPE-APPLICATION-DATA:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Invalid inner content type $inner-type")

      return DecryptedRecord inner-type slices

  /** Clears retained traffic keys. */
  close -> none:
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

join-two_ a/ByteArray b/ByteArray -> ByteArray:
  out := ByteArray (a.size + b.size)
  out.replace 0 a
  out.replace a.size b
  return out

join-three_ a/ByteArray b/ByteArray c/ByteArray -> ByteArray:
  out := ByteArray (a.size + b.size + c.size)
  out.replace 0 a
  out.replace a.size b
  out.replace (a.size + b.size) c
  return out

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
