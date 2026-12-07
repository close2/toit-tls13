// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import expect show *
import io
import monitor

import ..src.alert
import ..src.cipher-suite
import ..src.record

class PipeReader_ extends io.CloseableReader:
  chunks_/Deque := Deque
  signal_/monitor.Signal := monitor.Signal
  closed_/bool := false
  max-chunk_/int?

  constructor --max-chunk/int?=null:
    max-chunk_ = max-chunk

  push data/ByteArray -> none:
    if closed_: throw "PIPE_CLOSED"
    if data.size == 0: return
    chunks_.add data
    signal_.raise

  close-write -> none:
    closed_ = true
    signal_.raise

  read_ -> ByteArray?:
    while chunks_.is-empty:
      if closed_: return null
      signal_.wait: not chunks_.is-empty or closed_
    head := chunks_.first as ByteArray
    if max-chunk_ and head.size > max-chunk_:
      part := head[..max-chunk_]
      chunks_.remove-first
      chunks_.insert --at=0 head[max-chunk_..]
      return part
    return chunks_.remove-first as ByteArray

  close_ -> none:
    closed_ = true
    chunks_.clear
    signal_.raise

class PipeWriter_ extends io.CloseableWriter:
  target_/PipeReader_

  constructor .target_:

  try-write_ data/io.Data from/int to/int -> int:
    if to == from: return 0
    chunk := ByteArray (to - from)
    data.write-to-byte-array chunk --at=0 from to
    target_.push chunk
    return chunk.size

  close_ -> none:
    target_.close-write

make-key-pair suite/CipherSuite seed/int -> TrafficKeys:
  key := ByteArray suite.key-size: (seed + it) & 0xff
  iv := ByteArray suite.iv-size: (seed * 3 + it) & 0xff
  return TrafficKeys --key=key --iv=iv

test-fragmented-reads-and-multi-record-writes:
  [1, 7, 513].do: | chunk-size |
    reader-pipe := PipeReader_ --max-chunk=chunk-size
    writer-pipe := PipeWriter_ reader-pipe

    writer := RecordWriter writer-pipe TLS-AES-256-GCM-SHA384 --max-plaintext-size=2048
    reader := RecordReader reader-pipe TLS-AES-256-GCM-SHA384

    writer.set-write-keys (make-key-pair TLS-AES-256-GCM-SHA384 0x10)
    reader.set-read-keys (make-key-pair TLS-AES-256-GCM-SHA384 0x10)

    // 6.5 KB payload spans 4 TLS records (> 2048 B each) and > 512 B AEAD chunks.
    payload := ByteArray 6500: (it * 31 + 7) & 0xff

    task::
      written := writer.write-encrypted payload --content-type=RECORD-TYPE-APPLICATION-DATA
      expect-equals payload.size written
      writer.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
      writer-pipe.close

    received := io.Buffer
    while true:
      rec := reader.read-encrypted
      if not rec: break
      expect-equals RECORD-TYPE-APPLICATION-DATA rec.content-type
      while true:
        slice := rec.next-slice
        if not slice: break
        received.write slice

    expect-equals payload received.bytes
    expect reader.is-peer-closed

test-padding-ccs-and-coalesced-records:
  reader-pipe := PipeReader_
  writer-pipe := PipeWriter_ reader-pipe
  suite := TLS-AES-256-GCM-SHA384

  key := ByteArray suite.key-size: (it + 0x55) & 0xff
  iv := ByteArray suite.iv-size: (it + 0x22) & 0xff
  write-keys := TrafficKeys --key=key.copy --iv=iv.copy
  read-keys := TrafficKeys --key=key.copy --iv=iv.copy

  reader := RecordReader reader-pipe suite
  reader.allow-ccs = true
  reader.set-read-keys read-keys

  // Inject dummy ChangeCipherSpec before encrypted record.
  writer-pipe.write #[RECORD-TYPE-CHANGE-CIPHER-SPEC, 3, 3, 0, 1, 1]

  // Manually craft an encrypted record with inner content type 23 + 19 bytes of zero padding.
  inner := ByteArray (5 + 1 + 19)
  inner.replace 0 "hello".to-byte-array
  inner[5] = RECORD-TYPE-APPLICATION-DATA
  wire-len := inner.size + suite.tag-size
  header := #[RECORD-TYPE-APPLICATION-DATA, 3, 3, (wire-len >> 8) & 0xff, wire-len & 0xff]
  enc := suite.new-encryptor write-keys.key write-keys.next-nonce
  ct := enc.encrypt inner --authenticated-data=header
  writer-pipe.write header
  writer-pipe.write ct

  // Second record in the same pipe: zero-length app data + 5 bytes padding, followed by real data.
  inner2 := ByteArray 6
  inner2[0] = RECORD-TYPE-APPLICATION-DATA
  wire-len2 := inner2.size + suite.tag-size
  header2 := #[RECORD-TYPE-APPLICATION-DATA, 3, 3, (wire-len2 >> 8) & 0xff, wire-len2 & 0xff]
  enc2 := suite.new-encryptor write-keys.key write-keys.next-nonce
  ct2 := enc2.encrypt inner2 --authenticated-data=header2
  writer-pipe.write header2
  writer-pipe.write ct2

  rec1 := reader.read-encrypted
  expect-not-null rec1
  expect-equals RECORD-TYPE-APPLICATION-DATA rec1.content-type
  expect-equals "hello" rec1.read-all.to-string

  rec2 := reader.read-encrypted
  expect-not-null rec2
  expect-equals 0 rec2.read-all.size

test-bad-tag-and-record-size-limit:
  reader-pipe := PipeReader_
  writer-pipe := PipeWriter_ reader-pipe

  writer := RecordWriter writer-pipe TLS-AES-256-GCM-SHA384
  reader := RecordReader reader-pipe TLS-AES-256-GCM-SHA384

  writer.set-write-keys (make-key-pair TLS-AES-256-GCM-SHA384 0x77)
  reader.set-read-keys (make-key-pair TLS-AES-256-GCM-SHA384 0x77)
  reader.set-local-record-size-limit 64

  // Capture a valid ciphertext and flip 1 bit in the tag.
  raw-pipe := PipeReader_
  raw-writer := RecordWriter (PipeWriter_ raw-pipe) TLS-AES-256-GCM-SHA384
  raw-writer.set-write-keys (make-key-pair TLS-AES-256-GCM-SHA384 0x77)
  raw-writer.write-encrypted "secret message".to-byte-array --content-type=RECORD-TYPE-APPLICATION-DATA
  raw-pipe.close-write

  wire := raw-pipe.read-all
  wire[wire.size - 1] ^= 0x01
  writer-pipe.write wire

  err := catch:
    reader.read-encrypted
  expect-not-null err
  expect (err is TlsAlertException)
  expect-equals ALERT-BAD-RECORD-MAC (err as TlsAlertException).description

  // Test record_size_limit overflow (64 bytes inner max -> 64 bytes plaintext + 1 type = 65 > 64).
  reader2-pipe := PipeReader_
  writer2 := RecordWriter (PipeWriter_ reader2-pipe) TLS-AES-256-GCM-SHA384
  reader2 := RecordReader reader2-pipe TLS-AES-256-GCM-SHA384
  writer2.set-write-keys (make-key-pair TLS-AES-256-GCM-SHA384 0x88)
  reader2.set-read-keys (make-key-pair TLS-AES-256-GCM-SHA384 0x88)
  reader2.set-local-record-size-limit 64

  writer2.write-encrypted (ByteArray 64: 0x41) --content-type=RECORD-TYPE-APPLICATION-DATA
  overflow-err := catch:
    reader2.read-encrypted
  expect-not-null overflow-err
  expect (overflow-err is TlsAlertException)
  expect-equals ALERT-RECORD-OVERFLOW (overflow-err as TlsAlertException).description

main:
  test-fragmented-reads-and-multi-record-writes
  test-padding-ccs-and-coalesced-records
  test-bad-tag-and-record-size-limit
  print "record_test: ALL PASSED"
