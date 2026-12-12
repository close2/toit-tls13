// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
Unit tests of the TLS 1.2 building blocks: the PRF and record protection.
*/

import expect show *
import io

import ..src.alert
import ..src.cipher-suite
import ..src.constants
import ..src.record
import ..src.tls12-client

main:
  test-prf
  test-record-round-trip
  test-record-tampering
  test-warning-alerts
  test-no-record-limit
  print "tls12-test: ALL PASSED"

hex str/string -> ByteArray:
  return ByteArray str.size / 2: int.parse str[it * 2..it * 2 + 2] --radix=16

test-prf:
  // Published TLS 1.2 PRF test vectors (IETF TLS mailing list, 2009).
  out256 := tls12-prf TLS-AES-128-GCM-SHA256
      hex "9bbe436ba940f017b17652849a71db35"
      "test label"
      hex "a0ba9f936cda311827a6f796ffd5198c"
      100
  expect-equals
      hex "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66"
      out256
  out384 := tls12-prf TLS-AES-256-GCM-SHA384
      hex "b80b733d6ceefcdc71566ea48e5567df"
      "test label"
      hex "cd665cf6a8447dd6ff8b27555edb7465"
      148
  expect-equals
      hex "7b0c18e9ced410ed1804f2cfa34a336a1c14dffb4900bb5fd7942107e81c83cde9ca0faa60be9fe34f82b1233c9146a0e534cb400fed2700884f9dc236f80edd8bfa961144c9e8d792eca722a7b32fc3d416d473ebc2c5fd4abfdad05d9184259b5bf8cd4d90fa0d31e2dec479e4f1a26066f2eea9a69236a3e52655c9e9aee691c8f3a26854308d5eaa3be85e0990703d73e56f"
      out384

make-keys suite/Tls12CipherSuite seed/int -> TrafficKeys:
  key := ByteArray suite.aead.key-size: (seed + it) & 0xff
  iv := ByteArray suite.fixed-iv-size: (seed * 3 + it) & 0xff
  return TrafficKeys --key=key --iv=iv

/** Writes records with $suite into a buffer and returns the wire bytes. */
write-records suite/Tls12CipherSuite [block] -> ByteArray:
  buffer := io.Buffer
  writer := RecordWriter buffer suite.aead --max-plaintext-size=1000
  writer.set-tls12-write-keys (make-keys suite 7) --explicit-nonce-size=suite.explicit-nonce-size
  block.call writer
  return buffer.bytes

new-reader suite/Tls12CipherSuite wire/ByteArray -> RecordReader:
  reader := RecordReader (io.Reader wire) suite.aead --require-close-notify=false
  reader.set-tls12-read-keys (make-keys suite 7) --explicit-nonce-size=suite.explicit-nonce-size
  return reader

test-record-round-trip:
  DEFAULT-TLS12-CLIENT-CIPHER-SUITES.do: | suite/Tls12CipherSuite |
    payload := ByteArray 2500: (it * 13) & 0xff
    wire := write-records suite: | writer/RecordWriter |
      writer.write-encrypted payload
      writer.write-encrypted #[1, 2, 3] --content-type=RECORD-TYPE-HANDSHAKE
      writer.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY

    // The payload is split into three records of at most 1000 bytes, followed
    // by a handshake record and an alert, each with its real content type.
    types := []
    pos := 0
    while pos < wire.size:
      types.add wire[pos]
      expect-equals LEGACY-VERSION-TLS12 (io.BIG-ENDIAN.uint16 wire pos + 1)
      length := io.BIG-ENDIAN.uint16 wire pos + 3
      if wire[pos] == RECORD-TYPE-APPLICATION-DATA:
        expect length <= suite.explicit-nonce-size + 1000 + suite.aead.tag-size
      pos += 5 + length
    expect-equals [23, 23, 23, 22, 21] types
    // AES-GCM records start with the sequence number as explicit nonce.
    if suite.explicit-nonce-size == 8:
      expect-equals #[0, 0, 0, 0, 0, 0, 0, 0] wire[5..13]

    reader := new-reader suite wire
    received := io.Buffer
    3.repeat:
      rec := reader.read-encrypted
      expect-equals RECORD-TYPE-APPLICATION-DATA rec.content-type
      received.write rec.read-all
    expect-equals payload received.bytes
    rec := reader.read-encrypted
    expect-equals RECORD-TYPE-HANDSHAKE rec.content-type
    expect-equals #[1, 2, 3] rec.read-all
    // close_notify.
    expect-null reader.read-encrypted
    expect reader.is-peer-closed

test-record-tampering:
  suite := TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256
  wire := write-records suite: | writer/RecordWriter |
    writer.write-encrypted "hello".to-byte-array

  // Flipping a bit of the ciphertext, the explicit nonce, or the
  // (authenticated) content type must fail.
  [5 + 8 + 1, 5 + 2, 0].do: | index |
    tampered := wire.copy
    if index == 0:
      tampered[0] = RECORD-TYPE-HANDSHAKE
    else:
      tampered[index] ^= 0x01
    err := catch: (new-reader suite tampered).read-encrypted
    expect (err is TlsAlertException)
    expect-equals ALERT-BAD-RECORD-MAC (err as TlsAlertException).description

  // ChangeCipherSpec after the keys are active (renegotiation) is rejected.
  ccs := #[RECORD-TYPE-CHANGE-CIPHER-SPEC, 3, 3, 0, 1, 1]
  err := catch: (new-reader suite ccs).read-encrypted
  expect (err is TlsAlertException)
  expect-equals ALERT-UNEXPECTED-MESSAGE (err as TlsAlertException).description

test-warning-alerts:
  suite := TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256
  wire := write-records suite: | writer/RecordWriter |
    writer.write-alert ALERT-LEVEL-WARNING 112  // unrecognized_name.
    writer.write-encrypted "data".to-byte-array
  // Ignored in TLS 1.2 mode.
  reader := new-reader suite wire
  reader.ignore-warning-alerts = true
  expect-equals "data" reader.read-encrypted.read-all.to-string
  // Fatal otherwise (TLS 1.3 semantics).
  err := catch: (new-reader suite wire).read-encrypted
  expect (err is TlsAlertException)
  expect-equals 112 (err as TlsAlertException).description

test-no-record-limit:
  // TLS 1.2 has no KeyUpdate: the TLS 1.3 per-key record limit must not end
  // long-lived connections.
  suite := TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256
  buffer := io.Buffer
  writer := RecordWriter buffer suite.aead
  write-keys := make-keys suite 7
  write-keys.seq_ = AEAD-HARD-SEQUENCE-LIMIT + 5
  writer.set-tls12-write-keys write-keys --explicit-nonce-size=suite.explicit-nonce-size
  writer.write-encrypted "late".to-byte-array
  reader := RecordReader (io.Reader buffer.bytes) suite.aead --require-close-notify=false
  read-keys := make-keys suite 7
  read-keys.seq_ = AEAD-HARD-SEQUENCE-LIMIT + 5
  reader.set-tls12-read-keys read-keys --explicit-nonce-size=suite.explicit-nonce-size
  expect-equals "late" reader.read-encrypted.read-all.to-string
