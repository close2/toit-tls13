// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import expect show *
import io
import monitor

import ..src.alert
import ..src.cipher-suite
import ..src.constants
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

test-padding-ccs-and-empty-records:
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

  // Empty app_data record followed by padded "hello" record.
  inner-empty := ByteArray 6
  inner-empty[0] = RECORD-TYPE-APPLICATION-DATA
  wire-len-e := inner-empty.size + suite.tag-size
  header-e := #[RECORD-TYPE-APPLICATION-DATA, 3, 3, (wire-len-e >> 8) & 0xff, wire-len-e & 0xff]
  enc-e := suite.new-encryptor write-keys.key write-keys.next-nonce
  ct-e := enc-e.encrypt inner-empty --authenticated-data=header-e
  writer-pipe.write header-e
  writer-pipe.write ct-e

  inner := ByteArray (5 + 1 + 19)
  inner.replace 0 "hello".to-byte-array
  inner[5] = RECORD-TYPE-APPLICATION-DATA
  wire-len := inner.size + suite.tag-size
  header := #[RECORD-TYPE-APPLICATION-DATA, 3, 3, (wire-len >> 8) & 0xff, wire-len & 0xff]
  enc := suite.new-encryptor write-keys.key write-keys.next-nonce
  ct := enc.encrypt inner --authenticated-data=header
  writer-pipe.write header
  writer-pipe.write ct

  rec1 := reader.read-encrypted
  expect-not-null rec1
  expect-equals RECORD-TYPE-APPLICATION-DATA rec1.content-type
  expect-equals "hello" rec1.read-all.to-string

  // Empty inner handshake record MUST be rejected (RFC 8446 §5.4).
  inner-hs := #[RECORD-TYPE-HANDSHAKE, 0, 0]
  wire-hs := inner-hs.size + suite.tag-size
  hdr-hs := #[RECORD-TYPE-APPLICATION-DATA, 3, 3, (wire-hs >> 8) & 0xff, wire-hs & 0xff]
  enc-hs := suite.new-encryptor write-keys.key write-keys.next-nonce
  ct-hs := enc-hs.encrypt inner-hs --authenticated-data=hdr-hs
  writer-pipe.write hdr-hs
  writer-pipe.write ct-hs

  err-hs := catch: reader.read-encrypted
  expect (err-hs is TlsAlertException)
  expect-equals ALERT-UNEXPECTED-MESSAGE (err-hs as TlsAlertException).description

test-bad-tag-and-early-record-size-limit:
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

  // M1: Early record_size_limit enforcement rejects oversized header BEFORE decrypting tag.
  reader2-pipe := PipeReader_
  writer2 := PipeWriter_ reader2-pipe
  reader2 := RecordReader reader2-pipe TLS-AES-256-GCM-SHA384
  reader2.set-read-keys (make-key-pair TLS-AES-256-GCM-SHA384 0x88)
  reader2.set-local-record-size-limit 64

  // wire-len = 65 + 16 = 81 > 64 + 16; send only header without body to prove header-time rejection.
  writer2.write #[RECORD-TYPE-APPLICATION-DATA, 3, 3, 0, 81]
  overflow-err := catch:
    reader2.read-encrypted
  expect-not-null overflow-err
  expect (overflow-err is TlsAlertException)
  expect-equals ALERT-RECORD-OVERFLOW (overflow-err as TlsAlertException).description

test-h3-h5-alert-ccs-eof-and-truncation:
  suite := TLS-AES-256-GCM-SHA384

  // H3.1: Unencrypted outer alert rejected once encrypted (allow-plaintext-alerts=false).
  p1 := PipeReader_
  w1 := PipeWriter_ p1
  r1 := RecordReader p1 suite
  r1.set-read-keys (make-key-pair suite 0x11)
  w1.write #[RECORD-TYPE-ALERT, 3, 3, 0, 2, ALERT-LEVEL-FATAL, ALERT-DECODE-ERROR]
  e1 := catch: r1.read-encrypted
  expect (e1 is TlsAlertException)
  expect-equals ALERT-UNEXPECTED-MESSAGE (e1 as TlsAlertException).description

  // H3.2: > 2 dummy CCS records rejected.
  p2 := PipeReader_
  w2 := PipeWriter_ p2
  r2 := RecordReader p2 suite
  r2.allow-ccs = true
  r2.set-read-keys (make-key-pair suite 0x12)
  3.repeat: w2.write #[RECORD-TYPE-CHANGE-CIPHER-SPEC, 3, 3, 0, 1, 1]
  e2 := catch: r2.read-encrypted
  expect (e2 is TlsAlertException)
  expect-equals ALERT-UNEXPECTED-MESSAGE (e2 as TlsAlertException).description

  // H3.3: > 16 consecutive user_canceled alerts rejected.
  p3 := PipeReader_
  w3 := RecordWriter (PipeWriter_ p3) suite
  r3 := RecordReader p3 suite
  w3.set-write-keys (make-key-pair suite 0x13)
  r3.set-read-keys (make-key-pair suite 0x13)
  17.repeat: w3.write-alert ALERT-LEVEL-WARNING ALERT-USER-CANCELED
  e3 := catch: r3.read-encrypted
  expect (e3 is TlsAlertException)
  expect-equals ALERT-UNEXPECTED-MESSAGE (e3 as TlsAlertException).description

  // H3.4: Plaintext close_notify in read-plaintext-handshake-chunk returns null immediately.
  p4 := PipeReader_
  w4 := PipeWriter_ p4
  r4 := RecordReader p4 suite
  w4.write #[RECORD-TYPE-ALERT, 3, 3, 0, 2, ALERT-LEVEL-WARNING, ALERT-CLOSE-NOTIFY]
  expect-null r4.read-plaintext-handshake-chunk
  expect r4.is-peer-closed

  // H5.1: 1..4 trailing bytes at EOF raise ALERT-DECODE-ERROR.
  p5 := PipeReader_
  w5 := PipeWriter_ p5
  r5 := RecordReader p5 suite
  r5.set-read-keys (make-key-pair suite 0x14)
  w5.write #[RECORD-TYPE-APPLICATION-DATA, 3, 3, 0]
  w5.close
  e5 := catch: r5.read-encrypted
  expect (e5 is TlsAlertException)
  expect-equals ALERT-DECODE-ERROR (e5 as TlsAlertException).description

  // H5.2: Clean TCP FIN without close_notify raises UNEXPECTED_END_OF_READER when require-close-notify=true.
  p6 := PipeReader_
  w6 := PipeWriter_ p6
  r6 := RecordReader p6 suite
  r6.set-read-keys (make-key-pair suite 0x15)
  w6.close
  e6 := catch: r6.read-encrypted
  expect-equals io.Reader.UNEXPECTED-END-OF-READER e6

/**
Decrypts records that arrive in irregular pieces, some of which span record
  boundaries, and checks that plaintext slices handed out earlier stay intact.

The reader decrypts into the buffers of ciphertext it has already consumed,
  so this catches any aliasing between those buffers and later reads.
*/
test-irregular-reads-keep-slices-intact:
  [false, true].do: | tls12 |
    suite := tls12 ? TLS-AES-128-GCM-SHA256 : TLS-CHACHA20-POLY1305-SHA256
    sink := PipeReader_
    writer := RecordWriter (PipeWriter_ sink) suite --max-plaintext-size=2048
    keys := make-key-pair suite 0x20
    if tls12:
      writer.set-tls12-write-keys keys --explicit-nonce-size=8
    else:
      writer.set-write-keys keys
    payload := ByteArray 20_000: (it * 17 + 3) & 0xff
    writer.write-encrypted payload --content-type=RECORD-TYPE-APPLICATION-DATA
    writer.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
    sink.close-write
    wire := io.Buffer
    while chunk := sink.read: wire.write chunk
    ciphertext := wire.bytes

    // Deliver the ciphertext in pieces of irregular sizes, growing and shrinking.
    pieces := []
    pos := 0
    i := 0
    while pos < ciphertext.size:
      size := min (ciphertext.size - pos) [1, 3000, 17, 900, 2100, 5, 1400, 1401, 64, 4096][i++ % 10]
      // Fresh arrays, like a socket returns them.
      pieces.add ciphertext[pos..pos + size].copy
      pos += size
    pipe := PipeReader_
    pieces.do: pipe.push it
    pipe.close-write

    reader := RecordReader pipe suite
    read-keys := make-key-pair suite 0x20
    if tls12:
      reader.set-tls12-read-keys read-keys --explicit-nonce-size=8
    else:
      reader.set-read-keys read-keys
    slices := []
    while rec := reader.read-encrypted:
      while slice := rec.next-slice: slices.add slice
    // Only check the slices once everything has been read.
    received := io.Buffer
    slices.do: received.write it
    expect-equals payload received.bytes
    expect reader.is-peer-closed

main:
  test-fragmented-reads-and-multi-record-writes
  test-irregular-reads-keep-slices-intact
  test-padding-ccs-and-empty-records
  test-bad-tag-and-early-record-size-limit
  test-h3-h5-alert-ccs-eof-and-truncation
  print "record-test: ALL PASSED"
