// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
Test helpers: a minimal pure-Toit X.509 v3 certificate builder (ECDSA issuers).
*/

import crypto.ec show EcKey EcKeyPair
import encoding.base64
import io
import monitor
import net
import net.tcp

OID-ECDSA-SHA256_ ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
OID-ECDSA-SHA384_ ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]
OID-ECDSA-SHA512_ ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]
OID-CN_ ::= #[0x55, 0x04, 0x03]
OID-SAN_ ::= #[0x55, 0x1d, 0x11]
OID-BASIC-CONSTRAINTS_ ::= #[0x55, 0x1d, 0x13]
OID-KEY-USAGE_ ::= #[0x55, 0x1d, 0x0f]

der-tlv tag/int content/ByteArray -> ByteArray:
  buf := io.Buffer
  buf.write-byte tag
  size := content.size
  if size < 0x80:
    buf.write-byte size
  else if size < 0x100:
    buf.write-byte 0x81
    buf.write-byte size
  else:
    buf.write-byte 0x82
    buf.big-endian.write-uint16 size
  buf.write content
  return buf.bytes

der-concat items/List -> ByteArray:
  buf := io.Buffer
  items.do: buf.write (it as ByteArray)
  return buf.bytes

der-seq items/List -> ByteArray:
  return der-tlv 0x30 (der-concat items)

der-small-int value/int -> ByteArray:
  if value < 0x80: return der-tlv 0x02 #[value]
  return der-tlv 0x02 #[0x00, value]

der-name cn/string -> ByteArray:
  atv := der-seq [der-tlv 0x06 OID-CN_, der-tlv 0x0c cn.to-byte-array]
  return der-seq [der-tlv 0x31 atv]

der-generalized-time epoch-s/int -> ByteArray:
  t := (Time.epoch --s=epoch-s).utc
  two := : | v/int | v < 10 ? "0$v" : "$v"
  s := "$t.year$(two.call t.month)$(two.call t.day)$(two.call t.h)$(two.call t.m)$(two.call t.s)Z"
  return der-tlv 0x18 s.to-byte-array

der-extension oid/ByteArray value/ByteArray --critical/bool=false -> ByteArray:
  items := [der-tlv 0x06 oid]
  if critical: items.add #[0x01, 0x01, 0xff]
  items.add (der-tlv 0x04 value)
  return der-seq items

/** Returns `[signature-algorithm-oid, EcKey hash id]` for the curve of $key. */
ecdsa-params_ key/EcKeyPair -> List:
  size := key.public-key.der.size
  if size == 91: return [OID-ECDSA-SHA256_, EcKey.SHA-256]
  if size == 120: return [OID-ECDSA-SHA384_, EcKey.SHA-384]
  return [OID-ECDSA-SHA512_, EcKey.SHA-512]

/**
Builds a DER X.509 v3 certificate for $subject-key, signed by $issuer-key
  (self-signed when $issuer-key is null).
*/
make-test-certificate
    --subject-key/EcKeyPair
    --issuer-key/EcKeyPair?=null
    --subject-cn/string="test.local"
    --issuer-cn/string?=null
    --dns-names/List=[]
    --ip-addresses/List=[]
    --is-ca/bool=false
    --path-len/int?=null
    --not-before-s/int=(Time.now.s-since-epoch - 86400)
    --not-after-s/int=(Time.now.s-since-epoch + 86400)
    --serial/int=1 -> ByteArray:
  signer := issuer-key or subject-key
  params := ecdsa-params_ signer
  alg := der-seq [der-tlv 0x06 (params[0] as ByteArray)]

  exts := []
  if not dns-names.is-empty or not ip-addresses.is-empty:
    names := []
    dns-names.do: names.add (der-tlv 0x82 (it as string).to-byte-array)
    ip-addresses.do: names.add (der-tlv 0x87 (it as ByteArray))
    exts.add (der-extension OID-SAN_ (der-seq names))
  if is-ca:
    bc := [#[0x01, 0x01, 0xff]]
    if path-len != null: bc.add (der-small-int path-len)
    exts.add (der-extension OID-BASIC-CONSTRAINTS_ (der-seq bc) --critical)
    // keyUsage: keyCertSign | cRLSign.
    exts.add (der-extension OID-KEY-USAGE_ #[0x03, 0x02, 0x01, 0x06] --critical)

  tbs-items := [
    der-tlv 0xa0 (der-small-int 2),
    der-small-int serial,
    alg,
    der-name (issuer-cn or subject-cn),
    der-seq [der-generalized-time not-before-s, der-generalized-time not-after-s],
    der-name subject-cn,
    subject-key.public-key.der,
  ]
  if not exts.is-empty:
    tbs-items.add (der-tlv 0xa3 (der-seq exts))
  tbs := der-seq tbs-items
  sig := signer.private-key.sign tbs --hash=(params[1] as int)
  return der-seq [tbs, alg, der-tlv 0x03 (der-concat [#[0x00], sig])]

/** PEM-encodes $der as a `CERTIFICATE` block. */
to-pem-certificate der/ByteArray -> string:
  return "-----BEGIN CERTIFICATE-----\n$(base64.encode der)\n-----END CERTIFICATE-----\n"

/** In-memory unidirectional byte pipe used by $TestSocket. */
class TestPipe:
  chunks_/Deque := Deque
  signal_/monitor.Signal := monitor.Signal
  closed_/bool := false

  push data/ByteArray -> none:
    if closed_: throw "Broken pipe"
    if data.size == 0: return
    chunks_.add data
    signal_.raise

  close-write -> none:
    closed_ = true
    signal_.raise

  read -> ByteArray?:
    while chunks_.is-empty:
      if closed_: return null
      signal_.wait: (not chunks_.is-empty) or closed_
    return chunks_.remove-first as ByteArray

/**
In-memory `tcp.Socket`. Writes can be recorded ($record-writes) or stalled
  ($stall-write-latch / $stall-on-write-call) to simulate a peer that stopped reading.
*/
class TestSocket extends Object with io.CloseableInMixin io.CloseableOutMixin implements tcp.Socket:
  in-q_/TestPipe
  out-q_/TestPipe
  no-delay/bool := false
  closed_/bool := false
  recorded-writes/List := []
  record-writes/bool := false
  stall-write-latch/monitor.Latch? := null
  stall-on-write-call/int := -1
  write-calls_/int := 0

  constructor .in-q_ .out-q_:

  /** Returns `[client, server]` connected sockets. */
  static pair -> List:
    c-to-s := TestPipe
    s-to-c := TestPipe
    return [TestSocket s-to-c c-to-s, TestSocket c-to-s s-to-c]

  /** Stalls the n-th write call from now until the returned latch is set. */
  stall-next-write --n/int=1 -> monitor.Latch:
    latch := monitor.Latch
    stall-write-latch = latch
    stall-on-write-call = write-calls_ + n
    return latch

  read_ -> ByteArray?:
    return in-q_.read

  close-reader_ -> none:
    in-q_.close-write

  try-write_ data/io.Data from/int to/int -> int:
    if closed_: throw "Broken pipe"
    write-calls_++
    if stall-write-latch and write-calls_ == stall-on-write-call:
      stall-write-latch.get
    if closed_: throw "Broken pipe"
    if to == from: return 0
    buf := ByteArray (to - from)
    data.write-to-byte-array buf --at=0 from to
    if record-writes: recorded-writes.add buf.copy
    out-q_.push buf
    return buf.size

  close-writer_ -> none:
    out-q_.close-write

  read -> ByteArray?: return read_
  write data/io.Data from/int=0 to/int=data.byte-size -> int: return try-write_ data from to
  close-write -> none: close-writer_

  close -> none:
    if closed_: return
    closed_ = true
    in-q_.close-write
    out-q_.close-write
    mark-reader-closed_
    mark-writer-closed_

  local-address -> net.SocketAddress:
    return net.SocketAddress (net.IpAddress.parse "127.0.0.1") 443

  peer-address -> net.SocketAddress:
    return net.SocketAddress (net.IpAddress.parse "127.0.0.1") 12345

  mtu -> int: return 1500
