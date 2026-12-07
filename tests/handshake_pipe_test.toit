// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.ec show EcKey EcKeyPair
import crypto.sha show Sha384
import encoding.base64
import expect show *
import io
import io show BIG-ENDIAN
import monitor
import net
import net.tcp

import ..src.tls13
import ..src.handshake-codec
import ..src.key-schedule
import ..src.record

class PipeQueue_:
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

  try-ensure-buffered n/int -> bool:
    total := 0
    while true:
      total = 0
      chunks_.do: total += (it as ByteArray).size
      if total >= n: return true
      if closed_: return false
      signal_.wait: (not chunks_.is-empty) or closed_

  read -> ByteArray?:
    while chunks_.is-empty:
      if closed_: return null
      signal_.wait: (not chunks_.is-empty) or closed_
    return chunks_.remove-first as ByteArray

class MemorySocket_ extends Object with io.CloseableInMixin io.CloseableOutMixin implements tcp.Socket:
  in-q_/PipeQueue_
  out-q_/PipeQueue_
  no-delay/bool := false
  closed_/bool := false

  constructor .in-q_ .out-q_:

  static pair -> List:
    c-to-s := PipeQueue_
    s-to-c := PipeQueue_
    client := MemorySocket_ s-to-c c-to-s
    server := MemorySocket_ c-to-s s-to-c
    return [client, server]

  read_ -> ByteArray?:
    return in-q_.read

  close-reader_ -> none:
    in-q_.close-write

  try-write_ data/io.Data from/int to/int -> int:
    if closed_: throw "Broken pipe"
    if to == from: return 0
    buf := ByteArray (to - from)
    data.write-to-byte-array buf --at=0 from to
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

class FakeServerSocket_ implements tcp.ServerSocket:
  pending_/Deque := Deque
  signal_/monitor.Signal := monitor.Signal
  closed_/bool := false

  enqueue sock/tcp.Socket -> none:
    pending_.add sock
    signal_.raise

  accept -> tcp.Socket?:
    while pending_.is-empty:
      if closed_: return null
      signal_.wait: (not pending_.is-empty) or closed_
    return pending_.remove-first as tcp.Socket

  local-address -> net.SocketAddress:
    return net.SocketAddress (net.IpAddress.parse "127.0.0.1") 443

  close -> none:
    closed_ = true
    signal_.raise

encode-ext id/int payload/ByteArray -> ByteArray:
  out := ByteArray (4 + payload.size)
  BIG-ENDIAN.put-uint16 out 0 id
  BIG-ENDIAN.put-uint16 out 2 payload.size
  out.replace 4 payload
  return out

build-test-client-hello
    --session-id/ByteArray=(ByteArray 32: it)
    --cipher-suites/List=[0x1302]
    --versions/List=[0x0304]
    --groups/List=[0x0018]
    --sig-algs/List=[0x0503]
    --key-shares/List=[]
    --alpn/List=["http/1.1"]
    --sni/string?="test.local"
    --record-size-limit/int?=null
    --psk-modes/List=[PSK-DHE-KE]
    --psk-ticket/ByteArray?=null
    --psk-binder-key/ByteArray?=null
    --corrupt-binder/bool=false
    --include-grease-padding/bool=false -> ByteArray:
  exts := io.Buffer

  if include-grease-padding:
    // GREASE extension 0xaaaa.
    exts.write (encode-ext 0xaaaa #[0x00])

  if sni:
    name-bytes := sni.to-byte-array
    sni-buf := io.Buffer
    sni-buf.big-endian.write-uint16 (3 + name-bytes.size)
    sni-buf.write-byte 0
    sni-buf.big-endian.write-uint16 name-bytes.size
    sni-buf.write name-bytes
    exts.write (encode-ext EXT-SERVER-NAME sni-buf.bytes)

  if not versions.is-empty:
    vbuf := io.Buffer
    vbuf.write-byte (versions.size * 2)
    versions.do: vbuf.big-endian.write-uint16 it
    exts.write (encode-ext EXT-SUPPORTED-VERSIONS vbuf.bytes)

  if not groups.is-empty:
    gbuf := io.Buffer
    gbuf.big-endian.write-uint16 (groups.size * 2)
    groups.do: gbuf.big-endian.write-uint16 it
    exts.write (encode-ext EXT-SUPPORTED-GROUPS gbuf.bytes)

  if not sig-algs.is-empty:
    sbuf := io.Buffer
    sbuf.big-endian.write-uint16 (sig-algs.size * 2)
    sig-algs.do: sbuf.big-endian.write-uint16 it
    exts.write (encode-ext EXT-SIGNATURE-ALGORITHMS sbuf.bytes)

  if not alpn.is-empty:
    abuf := io.Buffer
    list := io.Buffer
    alpn.do: | proto |
      pb := (proto as string).to-byte-array
      list.write-byte pb.size
      list.write pb
    list-bytes := list.bytes
    abuf.big-endian.write-uint16 list-bytes.size
    abuf.write list-bytes
    exts.write (encode-ext EXT-ALPN abuf.bytes)

  if record-size-limit:
    rsl := ByteArray 2
    BIG-ENDIAN.put-uint16 rsl 0 record-size-limit
    exts.write (encode-ext EXT-RECORD-SIZE-LIMIT rsl)

  if not psk-modes.is-empty:
    pm := ByteArray (1 + psk-modes.size)
    pm[0] = psk-modes.size
    psk-modes.size.repeat: pm[1 + it] = psk-modes[it]
    exts.write (encode-ext EXT-PSK-KEY-EXCHANGE-MODES pm)

  if not key-shares.is-empty:
    ks-list := io.Buffer
    key-shares.do: | entry |
      group := entry[0] as int
      kex := entry[1] as ByteArray
      ks-list.big-endian.write-uint16 group
      ks-list.big-endian.write-uint16 kex.size
      ks-list.write kex
    ks-bytes := ks-list.bytes
    ks-ext := ByteArray (2 + ks-bytes.size)
    BIG-ENDIAN.put-uint16 ks-ext 0 ks-bytes.size
    ks-ext.replace 2 ks-bytes
    exts.write (encode-ext EXT-KEY-SHARE ks-ext)

  if include-grease-padding:
    // RFC 7685 padding extension (0x0015).
    exts.write (encode-ext 0x0015 (ByteArray 128))

  // Build pre_shared_key (must be last extension).
  psk-prefix/ByteArray? := null
  if psk-ticket:
    id-list-len := 2 + psk-ticket.size + 4
    psk-buf := io.Buffer
    psk-buf.big-endian.write-uint16 EXT-PRE-SHARED-KEY
    // ext_len = 2 (identities_len) + id_list_len + 2 (binders_len) + 1 (binder_len) + 48 (SHA384 binder)
    psk-buf.big-endian.write-uint16 (2 + id-list-len + 2 + 1 + 48)
    psk-buf.big-endian.write-uint16 id-list-len
    psk-buf.big-endian.write-uint16 psk-ticket.size
    psk-buf.write psk-ticket
    psk-buf.big-endian.write-uint32 1000
    psk-prefix = psk-buf.bytes

  exts-bytes := exts.bytes
  total-exts-len := exts-bytes.size + (psk-prefix ? (psk-prefix.size + 2 + 1 + 48) : 0)

  body-prefix := io.Buffer
  body-prefix.big-endian.write-uint16 TLS-VERSION-12
  body-prefix.write (crypto.random --size=32)
  body-prefix.write-byte session-id.size
  body-prefix.write session-id
  body-prefix.big-endian.write-uint16 (cipher-suites.size * 2)
  cipher-suites.do: body-prefix.big-endian.write-uint16 it
  body-prefix.write-byte 1
  body-prefix.write-byte 0
  body-prefix.big-endian.write-uint16 total-exts-len
  body-prefix.write exts-bytes
  if psk-prefix: body-prefix.write psk-prefix

  prefix-bytes := body-prefix.bytes
  total-body-len := prefix-bytes.size + (psk-prefix ? (2 + 1 + 48) : 0)
  msg := io.Buffer
  msg.write-byte HS-CLIENT-HELLO
  msg.write-byte ((total-body-len >> 16) & 0xff)
  msg.write-byte ((total-body-len >> 8) & 0xff)
  msg.write-byte (total-body-len & 0xff)
  msg.write prefix-bytes

  if psk-prefix:
    ks := KeySchedule TLS-AES-256-GCM-SHA384
    ks.add-transcript msg.bytes
    binder := ks.compute-finished-verify-data --base-key=psk-binder-key --transcript-hash=ks.transcript-hash
    if corrupt-binder: binder[0] ^= 0xff
    msg.big-endian.write-uint16 (1 + binder.size)
    msg.write-byte binder.size
    msg.write binder

  return msg.bytes

class TestServerHarness_:
  cert-kp/EcKeyPair
  config/ServerConfig
  raw-server/FakeServerSocket_
  tls-server/ServerSocket

  constructor --enable-resumption/bool=true:
    cert-kp = EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
    fake-der := #[0x30, 0x06, 0x02, 0x01, 0x01, 0x05, 0x00]
    pem-cert := "-----BEGIN CERTIFICATE-----\n$(base64.encode fake-der)\n-----END CERTIFICATE-----\n"
    chain := CertificateChain.from-pem --pem-chain=pem-cert --private-key=cert-kp.private-key.to-pem
    config = ServerConfig
        --certificate=chain
        --enable-resumption=enable-resumption
        --ephemeral-key-ttl=null
    raw-server = FakeServerSocket_
    tls-server = ServerSocket raw-server config

read-hs-message record-reader/RecordReader buffer/ByteArray? -> List:
  buf := buffer or #[]
  while buf.size < 4:
    rec := record-reader.read-encrypted
    expect-not-null rec
    expect-equals RECORD-TYPE-HANDSHAKE rec.content-type
    part := rec.read-all
    next := ByteArray (buf.size + part.size)
    next.replace 0 buf
    next.replace buf.size part
    buf = next
  msg-type := buf[0]
  body-len := (buf[1] << 16) | (buf[2] << 8) | buf[3]
  while buf.size < 4 + body-len:
    rec := record-reader.read-encrypted
    expect-not-null rec
    expect-equals RECORD-TYPE-HANDSHAKE rec.content-type
    part := rec.read-all
    next := ByteArray (buf.size + part.size)
    next.replace 0 buf
    next.replace buf.size part
    buf = next
  msg := buf[..4 + body-len]
  rem := buf[4 + body-len..]
  return [msg-type, msg, rem]

read-plaintext-server-hello reader/io.Reader -> ByteArray:
  hdr := reader.read-bytes 5
  expect-equals RECORD-TYPE-HANDSHAKE hdr[0]
  len := BIG-ENDIAN.uint16 hdr 3
  return reader.read-bytes len

parse-server-hello-extensions sh/ByteArray -> Map:
  // 4 (hs header) + 2 (version) + 32 (random) + 1 (sid_len)
  sid-len := sh[4 + 2 + 32]
  pos := 4 + 2 + 32 + 1 + sid-len
  // skip cipher_suite (2) + compression (1)
  pos += 3
  exts-len := BIG-ENDIAN.uint16 sh pos
  pos += 2
  end := pos + exts-len
  out := {:}
  while pos < end:
    etype := BIG-ENDIAN.uint16 sh pos
    elen := BIG-ENDIAN.uint16 sh (pos + 2)
    out[etype] = sh[pos + 4 .. pos + 4 + elen]
    pos += 4 + elen
  return out

run-client-handshake
    client-sock/MemorySocket_
    --use-hrr/bool=false
    --ticket/ByteArray?=null
    --ticket-psk/ByteArray?=null
    --corrupt-binder/bool=false
    --record-size-limit/int?=null -> List:
  suite := TLS-AES-256-GCM-SHA384
  ks := KeySchedule suite
  rw := RecordWriter client-sock.out suite
  rr := RecordReader client-sock.in suite
  rr.allow-ccs = true

  eph := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  eph-point := encode-p384-key-share eph
  session-id := crypto.random --size=32

  binder-key/ByteArray? := null
  if ticket:
    early := ks.derive-early-secret --psk=ticket-psk
    binder-key = ks.derive-binder-key early

  if use-hrr:
    // Send ClientHello1 with X25519MLKEM768 (1216 B) + X25519 (32 B) + GREASE, omitting P-384 key share.
    ch1 := build-test-client-hello
        --session-id=session-id
        --groups=[0x11ec, 0x001d, GROUP-SECP384R1]
        --key-shares=[
          [0x11ec, ByteArray 1216: 0x11],
          [0x001d, ByteArray 32: 0x22],
        ]
        --record-size-limit=record-size-limit
        --include-grease-padding=true
    ks.add-transcript ch1
    rw.write-plaintext-handshake ch1

    hrr := read-plaintext-server-hello client-sock.in
    expect-equals HRR-RANDOM hrr[6..38]
    ks.replace-for-hello-retry-request
    ks.add-transcript hrr

    // Read dummy CCS sent after HRR.
    ccs := client-sock.in.read-bytes 6
    expect-equals #[20, 3, 3, 0, 1, 1] ccs

    ch2 := build-test-client-hello
        --session-id=session-id
        --groups=[0x11ec, 0x001d, GROUP-SECP384R1]
        --key-shares=[[GROUP-SECP384R1, eph-point]]
        --record-size-limit=record-size-limit
    ks.add-transcript ch2
    rw.write-change-cipher-spec
    rw.write-plaintext-handshake ch2
  else:
    ch1 := build-test-client-hello
        --session-id=session-id
        --groups=[GROUP-SECP384R1]
        --key-shares=[[GROUP-SECP384R1, eph-point]]
        --record-size-limit=record-size-limit
        --psk-ticket=ticket
        --psk-binder-key=binder-key
        --corrupt-binder=corrupt-binder
        --include-grease-padding=true
    ks.add-transcript ch1
    rw.write-plaintext-handshake ch1

  sh := read-plaintext-server-hello client-sock.in
  expect-not-equals HRR-RANDOM sh[6..38]
  sh-exts := parse-server-hello-extensions sh
  expect (sh-exts.contains EXT-KEY-SHARE)
  ks-ext := sh-exts[EXT-KEY-SHARE] as ByteArray
  server-point := ks-ext[4..]
  shared := compute-p384-shared-secret eph.private-key server-point

  ks.add-transcript sh
  early := ks.derive-early-secret --psk=((sh-exts.contains EXT-PRE-SHARED-KEY) ? ticket-psk : null)
  hs := ks.derive-handshake-secrets
      --early-secret=early
      --shared-secret=shared
      --server-hello-transcript-hash=ks.transcript-hash

  rr.set-read-keys (TrafficKeys.from-secret suite hs.server-traffic-secret)
  rw.set-write-keys (TrafficKeys.from-secret suite hs.client-traffic-secret)

  // Read EncryptedExtensions.
  rem := #[]
  ee-res := read-hs-message rr rem
  expect-equals HS-ENCRYPTED-EXTENSIONS ee-res[0]
  ee-msg := ee-res[1] as ByteArray
  rem = ee-res[2] as ByteArray
  ks.add-transcript ee-msg

  // Check solicited record_size_limit echo.
  if record-size-limit:
    expect (ee-msg.size > 6)

  saw-cert := false
  next-res := read-hs-message rr rem
  if next-res[0] == HS-CERTIFICATE:
    saw-cert = true
    ks.add-transcript (next-res[1] as ByteArray)
    cv-res := read-hs-message rr (next-res[2] as ByteArray)
    expect-equals HS-CERTIFICATE-VERIFY cv-res[0]
    ks.add-transcript (cv-res[1] as ByteArray)
    next-res = read-hs-message rr (cv-res[2] as ByteArray)

  expect-equals HS-FINISHED next-res[0]
  s-fin := next-res[1] as ByteArray
  rem = next-res[2] as ByteArray
  expected-s-fin := ks.compute-finished-verify-data
      --base-key=hs.server-traffic-secret
      --transcript-hash=ks.transcript-hash
  expect-equals expected-s-fin s-fin[4..]
  ks.add-transcript s-fin

  app := ks.derive-application-secrets
      --handshake-secret=hs.handshake-secret
      --server-finished-transcript-hash=ks.transcript-hash

  // Send client Finished under client handshake keys.
  if not use-hrr:
    rw.write-change-cipher-spec
  c-fin-verify := ks.compute-finished-verify-data
      --base-key=hs.client-traffic-secret
      --transcript-hash=ks.transcript-hash
  c-fin := build-finished c-fin-verify
  ks.add-transcript c-fin
  rw.write-encrypted c-fin --content-type=RECORD-TYPE-HANDSHAKE

  // Switch to application traffic keys.
  rr.allow-ccs = false
  rr.set-read-keys (TrafficKeys.from-secret suite app.server-traffic-secret)
  rw.set-write-keys (TrafficKeys.from-secret suite app.client-traffic-secret)

  res-master := ks.derive-resumption-master-secret
      --master-secret=app.master-secret
      --client-finished-transcript-hash=ks.transcript-hash

  // Read NewSessionTicket emitted after Finished.
  nst-res := read-hs-message rr rem
  expect-equals HS-NEW-SESSION-TICKET nst-res[0]
  nst := nst-res[1] as ByteArray
  nonce-len := nst[12]
  nonce := nst[13 .. 13 + nonce-len]
  tlen := BIG-ENDIAN.uint16 nst (13 + nonce-len)
  new-ticket := nst[13 + nonce-len + 2 .. 13 + nonce-len + 2 + tlen]
  new-psk := ks.derive-resumption-psk --resumption-master-secret=res-master --ticket-nonce=nonce

  return [rw, rr, ks, app, saw-cert, new-ticket, new-psk]

test-p256-certificate-rejected:
  p256 := EcKeyPair.generate --curve=EcKey.CURVE-SECP256R1
  err := catch:
    CertificateChain --certificates=[#[0x30, 0x03, 0x05, 0x00]] --private-key=p256.private-key
  expect-not-null err
  expect (err.stringify.contains "UNSUPPORTED_CERTIFICATE_CURVE")

test-1rtt-key-update-and-resumption:
  harness := TestServerHarness_
  pair := MemorySocket_.pair
  client-raw := pair[0] as MemorySocket_
  server-raw := pair[1] as MemorySocket_
  harness.raw-server.enqueue server-raw

  server-sock := harness.tls-server.accept
  expect-not-null server-sock

  server-done := monitor.Latch
  task::
    expect-equals "ping" server-sock.in.read-string
    server-sock.out.write "pong"
    expect-equals "after-key-update" server-sock.in.read-string
    server-sock.out.write "pong2"
    expect-equals "http/1.1" server-sock.alpn-protocol
    expect-equals "test.local" server-sock.server-name
    expect-not server-sock.session-resumed
    server-sock.close
    server-done.set true

  res := run-client-handshake client-raw --use-hrr=false --record-size-limit=2048
  rw := res[0] as RecordWriter
  rr := res[1] as RecordReader
  ks := res[2] as KeySchedule
  app := res[3] as ApplicationSecrets
  saw-cert := res[4] as bool
  ticket := res[5] as ByteArray
  psk := res[6] as ByteArray

  expect saw-cert
  rw.write-encrypted "ping".to-byte-array
  rec1 := rr.read-encrypted
  expect-not-null rec1
  expect-equals "pong" rec1.read-all.to-string

  // Exercise client-initiated KeyUpdate with request_update=1.
  rw.write-encrypted (build-key-update --request-update=true) --content-type=RECORD-TYPE-HANDSHAKE
  c-secret := ks.derive-next-application-secret app.client-traffic-secret
  rw.set-write-keys (TrafficKeys.from-secret TLS-AES-256-GCM-SHA384 c-secret)

  // Server replies with KeyUpdate(0) before writing "pong2".
  ku-rec := rr.read-encrypted
  expect-not-null ku-rec
  expect-equals RECORD-TYPE-HANDSHAKE ku-rec.content-type
  ku-bytes := ku-rec.read-all
  expect-equals #[HS-KEY-UPDATE, 0, 0, 1, 0] ku-bytes
  s-secret := ks.derive-next-application-secret app.server-traffic-secret
  rr.set-read-keys (TrafficKeys.from-secret TLS-AES-256-GCM-SHA384 s-secret)

  rw.write-encrypted "after-key-update".to-byte-array
  rec2 := rr.read-encrypted
  expect-not-null rec2
  expect-equals "pong2" rec2.read-all.to-string

  expect-null rr.read-encrypted  // close_notify
  expect server-done.get

  // Second connection: PSK resumption with the issued ticket!
  pair2 := MemorySocket_.pair
  c2 := pair2[0] as MemorySocket_
  s2 := pair2[1] as MemorySocket_
  harness.raw-server.enqueue s2
  ss2 := harness.tls-server.accept
  done2 := monitor.Latch
  task::
    expect-equals "resumed-req" ss2.in.read-string
    expect ss2.session-resumed
    ss2.out.write "resumed-ok"
    ss2.close
    done2.set true

  res2 := run-client-handshake c2 --ticket=ticket --ticket-psk=psk
  expect-not (res2[4] as bool)  // Certificate message skipped!
  (res2[0] as RecordWriter).write-encrypted "resumed-req".to-byte-array
  r2 := (res2[1] as RecordReader).read-encrypted
  expect-equals "resumed-ok" r2.read-all.to-string
  expect done2.get

  // Third connection: valid ticket + tampered PSK binder MUST fail with ALERT-DECRYPT-ERROR (51).
  pair3 := MemorySocket_.pair
  c3 := pair3[0] as MemorySocket_
  s3 := pair3[1] as MemorySocket_
  harness.raw-server.enqueue s3
  ss3 := harness.tls-server.accept
  err3 := monitor.Latch
  task::
    e := catch: ss3.in.read
    err3.set e

  // Send tampered-binder ClientHello1.
  eph3 := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  ks3 := KeySchedule TLS-AES-256-GCM-SHA384
  early3 := ks3.derive-early-secret --psk=psk
  bk3 := ks3.derive-binder-key early3
  bad-ch := build-test-client-hello
      --key-shares=[[GROUP-SECP384R1, encode-p384-key-share eph3]]
      --psk-ticket=ticket
      --psk-binder-key=bk3
      --corrupt-binder=true
  (RecordWriter c3.out TLS-AES-256-GCM-SHA384).write-plaintext-handshake bad-ch

  caught3 := err3.get
  expect (caught3 is TlsAlertException)
  expect-equals ALERT-DECRYPT-ERROR (caught3 as TlsAlertException).description

test-hrr-2rtt-and-unknown-ticket-fallback:
  harness := TestServerHarness_
  pair := MemorySocket_.pair
  c := pair[0] as MemorySocket_
  s := pair[1] as MemorySocket_
  harness.raw-server.enqueue s
  ss := harness.tls-server.accept

  done := monitor.Latch
  task::
    expect-equals "hrr-hello" ss.in.read-string
    ss.out.write "hrr-world"
    ss.close
    done.set true

  res := run-client-handshake c --use-hrr=true
  expect (res[4] as bool)
  (res[0] as RecordWriter).write-encrypted "hrr-hello".to-byte-array
  rec := (res[1] as RecordReader).read-encrypted
  expect-equals "hrr-world" rec.read-all.to-string
  expect done.get

  // Unknown ticket falls back cleanly to a full 1-RTT handshake.
  pair2 := MemorySocket_.pair
  c2 := pair2[0] as MemorySocket_
  s2 := pair2[1] as MemorySocket_
  harness.raw-server.enqueue s2
  ss2 := harness.tls-server.accept
  done2 := monitor.Latch
  task::
    expect-equals "fallback-ok" ss2.in.read-string
    expect-not ss2.session-resumed
    ss2.close
    done2.set true

  res2 := run-client-handshake c2 --ticket=(ByteArray 64: 0xaa) --ticket-psk=(ByteArray 48: 0xbb)
  expect (res2[4] as bool)  // Full handshake with Certificate sent!
  (res2[0] as RecordWriter).write-encrypted "fallback-ok".to-byte-array
  expect done2.get

test-negative-alerts-and-empty-eof:
  harness := TestServerHarness_

  // 1. Speculative TCP close before ClientHello returns null quietly.
  pair0 := MemorySocket_.pair
  c0 := pair0[0] as MemorySocket_
  s0 := pair0[1] as MemorySocket_
  harness.raw-server.enqueue s0
  ss0 := harness.tls-server.accept
  c0.close
  expect-null ss0.in.read

  // 2. TLS 1.2 ClientHello (no supported_versions 0x0304) -> ALERT-PROTOCOL-VERSION (70).
  pair1 := MemorySocket_.pair
  c1 := pair1[0] as MemorySocket_
  s1 := pair1[1] as MemorySocket_
  harness.raw-server.enqueue s1
  ss1 := harness.tls-server.accept
  ch-tls12 := build-test-client-hello --versions=[0x0303]
  (RecordWriter c1.out TLS-AES-256-GCM-SHA384).write-plaintext-handshake ch-tls12
  err1 := catch: ss1.in.read
  expect (err1 is TlsAlertException)
  expect-equals ALERT-PROTOCOL-VERSION (err1 as TlsAlertException).description

  // 3. Missing secp384r1 in supported_groups -> ALERT-HANDSHAKE-FAILURE (40).
  pair2 := MemorySocket_.pair
  c2 := pair2[0] as MemorySocket_
  s2 := pair2[1] as MemorySocket_
  harness.raw-server.enqueue s2
  ss2 := harness.tls-server.accept
  ch-no-p384 := build-test-client-hello --groups=[0x001d]
  (RecordWriter c2.out TLS-AES-256-GCM-SHA384).write-plaintext-handshake ch-no-p384
  err2 := catch: ss2.in.read
  expect (err2 is TlsAlertException)
  expect-equals ALERT-HANDSHAKE-FAILURE (err2 as TlsAlertException).description

  // 4. Mismatched ALPN -> ALERT-NO-APPLICATION-PROTOCOL (120).
  pair3 := MemorySocket_.pair
  c3 := pair3[0] as MemorySocket_
  s3 := pair3[1] as MemorySocket_
  harness.raw-server.enqueue s3
  ss3 := harness.tls-server.accept
  ch-alpn := build-test-client-hello --alpn=["h2"]
  (RecordWriter c3.out TLS-AES-256-GCM-SHA384).write-plaintext-handshake ch-alpn
  err3 := catch: ss3.in.read
  expect (err3 is TlsAlertException)
  expect-equals ALERT-NO-APPLICATION-PROTOCOL (err3 as TlsAlertException).description

main:
  test-p256-certificate-rejected
  test-1rtt-key-update-and-resumption
  test-hrr-2rtt-and-unknown-ticket-fallback
  test-negative-alerts-and-empty-eof
  print "handshake_pipe_test: ALL PASSED"
