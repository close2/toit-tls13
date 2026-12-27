// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.ec show EcKey EcKeyPair
import encoding.base64
import expect show *
import io
import io show BIG-ENDIAN
import monitor
import net
import net.tcp

import ..src.tls13
import ..src.constants
import ..src.handshake-codec
import ..src.key-schedule
import ..src.record
import .test-helpers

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
  recorded-writes/List := []
  record-writes/bool := false
  stall-write-latch/monitor.Latch? := null
  stall-on-write-call/int := -1
  write-calls_/int := 0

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
    write-calls_++
    if stall-write-latch and write-calls_ == stall-on-write-call:
      stall-write-latch.get
    if to == from: return 0
    buf := ByteArray (to - from)
    data.write-to-byte-array buf --at=0 from to
    if record-writes:
      recorded-writes.add buf.copy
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

  accept -> tcp.Socket:
    while pending_.is-empty:
      if closed_: throw "NOT_CONNECTED"
      signal_.wait: (not pending_.is-empty) or closed_
    return pending_.remove-first as tcp.Socket

  local-address -> net.SocketAddress:
    return net.SocketAddress (net.IpAddress.parse "127.0.0.1") 443

  close -> none:
    closed_ = true
    signal_.raise

class ClientHandshakeResult_:
  suite/CipherSuite
  writer/RecordWriter
  reader/RecordReader
  key-schedule/KeySchedule
  app-secrets/ApplicationSecrets
  saw-certificate/bool
  ticket/ByteArray?
  psk/ByteArray?

  constructor
      --.suite
      --.writer
      --.reader
      --.key-schedule
      --.app-secrets
      --.saw-certificate
      --.ticket
      --.psk:

encode-ext id/int payload/ByteArray -> ByteArray:
  out := ByteArray (4 + payload.size)
  BIG-ENDIAN.put-uint16 out 0 id
  BIG-ENDIAN.put-uint16 out 2 payload.size
  out.replace 4 payload
  return out

build-test-client-hello
    --suite/CipherSuite=TLS-AES-256-GCM-SHA384
    --session-id/ByteArray=(ByteArray 32: it)
    --cipher-suites/List=[0x1302]
    --versions/List=[0x0304]
    --groups/List=[0x0018]
    --sig-algs/List=[0x0503]
    --key-shares/List=[]
    --include-key-share-ext/bool=true
    --include-groups-ext/bool=true
    --alpn/List=["http/1.1"]
    --sni/string?="test.local"
    --record-size-limit/int?=null
    --psk-modes/List=[PSK-DHE-KE]
    --include-psk-modes-ext/bool=true
    --psk-ticket/ByteArray?=null
    --psk-binder-key/ByteArray?=null
    --corrupt-binder/bool=false
    --include-grease-padding/bool=false
    --extra-ext-count/int=0 -> ByteArray:
  exts := io.Buffer

  if include-grease-padding:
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

  if include-groups-ext and not groups.is-empty:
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

  if include-psk-modes-ext and not psk-modes.is-empty:
    pm := ByteArray (1 + psk-modes.size)
    pm[0] = psk-modes.size
    psk-modes.size.repeat: pm[1 + it] = psk-modes[it]
    exts.write (encode-ext EXT-PSK-KEY-EXCHANGE-MODES pm)

  if include-key-share-ext:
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
    exts.write (encode-ext 0x0015 (ByteArray 128))

  extra-ext-count.repeat: | idx |
    exts.write (encode-ext (0x7000 + idx) #[0x01])

  // Build pre_shared_key (must be last extension).
  psk-prefix/ByteArray? := null
  binder-len := suite.hash-size
  if psk-ticket:
    id-list-len := 2 + psk-ticket.size + 4
    psk-buf := io.Buffer
    psk-buf.big-endian.write-uint16 EXT-PRE-SHARED-KEY
    psk-buf.big-endian.write-uint16 (2 + id-list-len + 2 + 1 + binder-len)
    psk-buf.big-endian.write-uint16 id-list-len
    psk-buf.big-endian.write-uint16 psk-ticket.size
    psk-buf.write psk-ticket
    psk-buf.big-endian.write-uint32 1000
    psk-prefix = psk-buf.bytes

  exts-bytes := exts.bytes
  total-exts-len := exts-bytes.size + (psk-prefix ? (psk-prefix.size + 2 + 1 + binder-len) : 0)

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
  total-body-len := prefix-bytes.size + (psk-prefix ? (2 + 1 + binder-len) : 0)
  msg := io.Buffer
  msg.write-byte HS-CLIENT-HELLO
  msg.write-byte ((total-body-len >> 16) & 0xff)
  msg.write-byte ((total-body-len >> 8) & 0xff)
  msg.write-byte (total-body-len & 0xff)
  msg.write prefix-bytes

  if psk-prefix:
    ks := KeySchedule suite
    ks.add-transcript msg.bytes
    binder := ks.compute-finished-verify-data --base-key=psk-binder-key --transcript-hash=ks.transcript-hash
    if corrupt-binder: binder[0] ^= 0xff
    msg.big-endian.write-uint16 (1 + binder.size)
    msg.write-byte binder.size
    msg.write binder

  return msg.bytes

/** Builds a real self-signed X.509 certificate for $kp. */
make-cert kp/EcKeyPair -> ByteArray:
  return make-test-certificate --subject-key=kp --dns-names=["test.local"]

class TestServerHarness_:
  cert-kp/EcKeyPair
  config/ServerConfig
  raw-server/FakeServerSocket_
  tls-server/ServerSocket

  constructor
      --enable-resumption/bool=true
      --cipher-suites/List=[TLS-AES-256-GCM-SHA384]
      --handshake-timeout/Duration=(Duration --s=10)
      --max-pending-handshakes/int=ServerConfig.DEFAULT-MAX-PENDING-HANDSHAKES:
    cert-kp = EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
    cert-der := make-cert cert-kp
    pem-cert := to-pem-certificate cert-der
    chain := CertificateChain.from-pem --pem-chain=pem-cert --private-key=cert-kp.private-key.to-pem
    config = ServerConfig
        --certificate=chain
        --cipher-suites=cipher-suites
        --enable-resumption=enable-resumption
        --handshake-timeout=handshake-timeout
        --max-pending-handshakes=max-pending-handshakes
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
  sid-len := sh[4 + 2 + 32]
  pos := 4 + 2 + 32 + 1 + sid-len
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
    --suite/CipherSuite=TLS-AES-256-GCM-SHA384
    --offered-suites/List?=null
    --use-hrr/bool=false
    --ticket/ByteArray?=null
    --ticket-psk/ByteArray?=null
    --corrupt-binder/bool=false
    --record-size-limit/int?=null -> ClientHandshakeResult_:
  suites-list := offered-suites or [suite.id]
  ks := KeySchedule suite
  rw := RecordWriter client-sock.out suite
  rr := RecordReader client-sock.in suite
  rr.allow-ccs = true

  eph := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  eph-point := (encode-ecdh-key-share GROUP-SECP384R1 eph)
  session-id := crypto.random --size=32

  binder-key/ByteArray? := null
  if ticket:
    early := ks.derive-early-secret --psk=ticket-psk
    binder-key = ks.derive-binder-key early

  if use-hrr:
    ch1 := build-test-client-hello
        --suite=suite
        --cipher-suites=suites-list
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

    ccs := client-sock.in.read-bytes 6
    expect-equals #[20, 3, 3, 0, 1, 1] ccs

    ch2 := build-test-client-hello
        --suite=suite
        --cipher-suites=suites-list
        --session-id=session-id
        --groups=[0x11ec, 0x001d, GROUP-SECP384R1]
        --key-shares=[[GROUP-SECP384R1, eph-point]]
        --record-size-limit=record-size-limit
    ks.add-transcript ch2
    rw.write-change-cipher-spec
    rw.write-plaintext-handshake ch2
  else:
    ch1 := build-test-client-hello
        --suite=suite
        --cipher-suites=suites-list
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
  shared := compute-ecdh-shared-secret GROUP-SECP384R1 eph.private-key server-point

  ks.add-transcript sh
  early := ks.derive-early-secret --psk=((sh-exts.contains EXT-PRE-SHARED-KEY) ? ticket-psk : null)
  hs := ks.derive-handshake-secrets
      --early-secret=early
      --shared-secret=shared
      --server-hello-transcript-hash=ks.transcript-hash

  rr.set-read-keys (TrafficKeys.from-secret suite hs.server-traffic-secret)
  rw.set-write-keys (TrafficKeys.from-secret suite hs.client-traffic-secret)

  rem := #[]
  ee-res := read-hs-message rr rem
  expect-equals HS-ENCRYPTED-EXTENSIONS ee-res[0]
  ee-msg := ee-res[1] as ByteArray
  rem = ee-res[2] as ByteArray
  ks.add-transcript ee-msg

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

  if not use-hrr:
    rw.write-change-cipher-spec
  c-fin-verify := ks.compute-finished-verify-data
      --base-key=hs.client-traffic-secret
      --transcript-hash=ks.transcript-hash
  c-fin := build-finished c-fin-verify
  ks.add-transcript c-fin
  rw.write-encrypted c-fin --content-type=RECORD-TYPE-HANDSHAKE

  rr.allow-ccs = false
  rr.set-read-keys (TrafficKeys.from-secret suite app.server-traffic-secret)
  rw.set-write-keys (TrafficKeys.from-secret suite app.client-traffic-secret)

  res-master := ks.derive-resumption-master-secret
      --master-secret=app.master-secret
      --client-finished-transcript-hash=ks.transcript-hash

  nst-res := read-hs-message rr rem
  expect-equals HS-NEW-SESSION-TICKET nst-res[0]
  nst := nst-res[1] as ByteArray
  nonce-len := nst[12]
  nonce := nst[13 .. 13 + nonce-len]
  tlen := BIG-ENDIAN.uint16 nst (13 + nonce-len)
  new-ticket := nst[13 + nonce-len + 2 .. 13 + nonce-len + 2 + tlen]
  new-psk := ks.derive-resumption-psk --resumption-master-secret=res-master --ticket-nonce=nonce

  return ClientHandshakeResult_
      --suite=suite
      --writer=rw
      --reader=rr
      --key-schedule=ks
      --app-secrets=app
      --saw-certificate=saw-cert
      --ticket=new-ticket
      --psk=new-psk

test-certificate-validation-p256-and-mismatch:
  // P-256 rejected.
  p256 := EcKeyPair.generate --curve=EcKey.CURVE-SECP256R1
  err := catch:
    CertificateChain --certificates=[make-cert p256] --private-key=p256.private-key
  expect-not-null err
  expect (err.stringify.contains "UNSUPPORTED_CERTIFICATE_CURVE")

  // M5: Mismatched P-384 leaf certificate and private key rejected.
  kp-a := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  kp-b := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  mismatch-err := catch:
    CertificateChain --certificates=[make-cert kp-a] --private-key=kp-b.private-key
  expect-not-null mismatch-err
  expect (mismatch-err.stringify.contains "CERTIFICATE_KEY_MISMATCH")

test-1rtt-key-update-resumption-and-corking:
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
    // R1: the KeyUpdate reply is deferred until our next application write.
    server-sock.out.write "ku-ack"

    // S1: no-delay=false corks multiple small header writes into 1 TLS record.
    server-raw.recorded-writes.clear
    server-raw.record-writes = true
    server-sock.no-delay = false
    ["HTTP/1.1 200 OK\r\n", "Content-Type", ": ", "text/plain", "\r\n", "\r\n", "pong2"].do:
      server-sock.out.write it
    expect-equals 0 server-raw.recorded-writes.size
    server-sock.no-delay = true
    expect-equals 1 server-raw.recorded-writes.size
    server-raw.record-writes = false

    expect-equals "http/1.1" server-sock.alpn-protocol
    expect-equals "test.local" server-sock.server-name
    expect-not server-sock.session-resumed
    server-sock.close
    server-done.set true

  res := run-client-handshake client-raw --use-hrr=false --record-size-limit=2048
  res.writer.write-encrypted "ping".to-byte-array
  rec1 := res.reader.read-encrypted
  expect-not-null rec1
  expect-equals "pong" rec1.read-all.to-string

  // Exercise client-initiated KeyUpdate with request_update=1.
  res.writer.write-encrypted (build-key-update --request-update=true) --content-type=RECORD-TYPE-HANDSHAKE
  c-secret := res.key-schedule.derive-next-application-secret res.app-secrets.client-traffic-secret
  res.writer.set-write-keys (TrafficKeys.from-secret res.suite c-secret)
  res.writer.write-encrypted "after-key-update".to-byte-array

  ku-rec := res.reader.read-encrypted
  expect-not-null ku-rec
  expect-equals RECORD-TYPE-HANDSHAKE ku-rec.content-type
  expect-equals #[HS-KEY-UPDATE, 0, 0, 1, 0] ku-rec.read-all
  s-secret := res.key-schedule.derive-next-application-secret res.app-secrets.server-traffic-secret
  res.reader.set-read-keys (TrafficKeys.from-secret res.suite s-secret)
  expect-equals "ku-ack" res.reader.read-encrypted.read-all.to-string

  rec2 := res.reader.read-encrypted
  expect-not-null rec2
  expect (rec2.read-all.to-string.ends-with "pong2")

  expect-null res.reader.read-encrypted
  expect server-done.get

  // Second connection: PSK resumption with issued ticket!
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

  res2 := run-client-handshake c2 --ticket=res.ticket --ticket-psk=res.psk
  expect-not res2.saw-certificate
  res2.writer.write-encrypted "resumed-req".to-byte-array
  r2 := res2.reader.read-encrypted
  expect-equals "resumed-ok" r2.read-all.to-string
  res2.writer.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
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

  eph3 := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  ks3 := KeySchedule TLS-AES-256-GCM-SHA384
  early3 := ks3.derive-early-secret --psk=res.psk
  bk3 := ks3.derive-binder-key early3
  bad-ch := build-test-client-hello
      --key-shares=[[GROUP-SECP384R1, (encode-ecdh-key-share GROUP-SECP384R1 eph3)]]
      --psk-ticket=res.ticket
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
  expect res.saw-certificate
  res.writer.write-encrypted "hrr-hello".to-byte-array
  rec := res.reader.read-encrypted
  expect-equals "hrr-world" rec.read-all.to-string
  res.writer.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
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

  res2 := run-client-handshake c2 --ticket=(ByteArray 78: 0xaa) --ticket-psk=(ByteArray 48: 0xbb)
  expect res2.saw-certificate
  res2.writer.write-encrypted "fallback-ok".to-byte-array
  res2.writer.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
  expect done2.get

test-m2-multi-suite-negotiation:
  harness := TestServerHarness_ --cipher-suites=[
    TLS-AES-256-GCM-SHA384,
    TLS-CHACHA20-POLY1305-SHA256,
    TLS-AES-128-GCM-SHA256,
  ]
  [TLS-CHACHA20-POLY1305-SHA256, TLS-AES-128-GCM-SHA256].do: | target-suite |
    pair := MemorySocket_.pair
    c := pair[0] as MemorySocket_
    s := pair[1] as MemorySocket_
    harness.raw-server.enqueue s
    ss := harness.tls-server.accept

    done := monitor.Latch
    task::
      expect-equals "suite-ping" ss.in.read-string
      expect-equals target-suite.id ss.cipher-suite.id
      ss.out.write "suite-pong"
      ss.close
      done.set true

    res := run-client-handshake c --suite=target-suite --offered-suites=[target-suite.id]
    res.writer.write-encrypted "suite-ping".to-byte-array
    rec := res.reader.read-encrypted
    expect-equals "suite-pong" rec.read-all.to-string
    res.writer.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
    expect done.get

    // Verify PSK resumption works on secondary cipher suites too.
    pair2 := MemorySocket_.pair
    c2 := pair2[0] as MemorySocket_
    s2 := pair2[1] as MemorySocket_
    harness.raw-server.enqueue s2
    ss2 := harness.tls-server.accept
    done2 := monitor.Latch
    task::
      expect-equals "suite-resume" ss2.in.read-string
      expect ss2.session-resumed
      expect-equals target-suite.id ss2.cipher-suite.id
      ss2.out.write "suite-resumed-ok"
      ss2.close
      done2.set true

    res2 := run-client-handshake c2 --suite=target-suite --offered-suites=[target-suite.id] --ticket=res.ticket --ticket-psk=res.psk
    expect-not res2.saw-certificate
    res2.writer.write-encrypted "suite-resume".to-byte-array
    rec2 := res2.reader.read-encrypted
    expect-equals "suite-resumed-ok" rec2.read-all.to-string
    res2.writer.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
    expect done2.get

test-h1-h2-h4-m3-hardening:
  harness := TestServerHarness_ --handshake-timeout=(Duration --ms=150)

  // H4: Silent peer sending 0 bytes times out at handshake-timeout even when using .in.read.
  pair-h4 := MemorySocket_.pair
  harness.raw-server.enqueue (pair-h4[1] as MemorySocket_)
  ss-h4 := harness.tls-server.accept
  start-ms := Time.monotonic-us / 1000
  err-h4 := catch: ss-h4.in.read
  elapsed-ms := (Time.monotonic-us / 1000) - start-ms
  expect-equals DEADLINE-EXCEEDED-ERROR err-h4
  expect (elapsed-ms < 2000)
  (pair-h4[0] as MemorySocket_).close

  // H1.1: > 64 extensions in ClientHello rejected with ALERT-DECODE-ERROR.
  pair-h1 := MemorySocket_.pair
  harness.raw-server.enqueue (pair-h1[1] as MemorySocket_)
  ss-h1 := harness.tls-server.accept
  eph1 := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  ch-many-exts := build-test-client-hello
      --key-shares=[[GROUP-SECP384R1, (encode-ecdh-key-share GROUP-SECP384R1 eph1)]]
      --extra-ext-count=65
  (RecordWriter (pair-h1[0] as MemorySocket_).out TLS-AES-256-GCM-SHA384).write-plaintext-handshake ch-many-exts
  err-h1 := catch: ss-h1.in.read
  expect (err-h1 is TlsAlertException)
  expect-equals ALERT-DECODE-ERROR (err-h1 as TlsAlertException).description

  // H1.2: Oversized ClientHello body (> MAX-CLIENT-HELLO-SIZE) rejected before allocation.
  pair-h1b := MemorySocket_.pair
  harness.raw-server.enqueue (pair-h1b[1] as MemorySocket_)
  ss-h1b := harness.tls-server.accept
  hdr-big := #[HS-CLIENT-HELLO, 0x00, 0x50, 0x00]  // 20,480 bytes
  (RecordWriter (pair-h1b[0] as MemorySocket_).out TLS-AES-256-GCM-SHA384).write-plaintext-handshake hdr-big
  err-h1b := catch: ss-h1b.in.read
  expect (err-h1b is TlsAlertException)
  expect-equals ALERT-DECODE-ERROR (err-h1b as TlsAlertException).description

  // M3.1: Missing key_share extension -> ALERT-MISSING-EXTENSION (109).
  pair-m3a := MemorySocket_.pair
  harness.raw-server.enqueue (pair-m3a[1] as MemorySocket_)
  ss-m3a := harness.tls-server.accept
  ch-no-ks := build-test-client-hello --include-key-share-ext=false
  (RecordWriter (pair-m3a[0] as MemorySocket_).out TLS-AES-256-GCM-SHA384).write-plaintext-handshake ch-no-ks
  err-m3a := catch: ss-m3a.in.read
  expect (err-m3a is TlsAlertException)
  expect-equals ALERT-MISSING-EXTENSION (err-m3a as TlsAlertException).description

  // M3.2: pre_shared_key without psk_key_exchange_modes -> ALERT-MISSING-EXTENSION (109).
  pair-m3b := MemorySocket_.pair
  harness.raw-server.enqueue (pair-m3b[1] as MemorySocket_)
  ss-m3b := harness.tls-server.accept
  ch-psk-no-modes := build-test-client-hello
      --key-shares=[[GROUP-SECP384R1, (encode-ecdh-key-share GROUP-SECP384R1 eph1)]]
      --include-psk-modes-ext=false
      --psk-ticket=(ByteArray 78: 0x11)
      --psk-binder-key=(ByteArray 48: 0x22)
  (RecordWriter (pair-m3b[0] as MemorySocket_).out TLS-AES-256-GCM-SHA384).write-plaintext-handshake ch-psk-no-modes
  err-m3b := catch: ss-m3b.in.read
  expect (err-m3b is TlsAlertException)
  expect-equals ALERT-MISSING-EXTENSION (err-m3b as TlsAlertException).description

  // M3.3: Invalid SNI hostname syntax rejected with ALERT-ILLEGAL-PARAMETER (47).
  pair-m3c := MemorySocket_.pair
  harness.raw-server.enqueue (pair-m3c[1] as MemorySocket_)
  ss-m3c := harness.tls-server.accept
  ch-bad-sni := build-test-client-hello
      --key-shares=[[GROUP-SECP384R1, (encode-ecdh-key-share GROUP-SECP384R1 eph1)]]
      --sni="bad host!"
  (RecordWriter (pair-m3c[0] as MemorySocket_).out TLS-AES-256-GCM-SHA384).write-plaintext-handshake ch-bad-sni
  err-m3c := catch: ss-m3c.in.read
  expect (err-m3c is TlsAlertException)
  expect-equals ALERT-ILLEGAL-PARAMETER (err-m3c as TlsAlertException).description

  // H2: Post-handshake key-change boundary violation & interleaved app_data mid-fragment.
  pair-h2 := MemorySocket_.pair
  c-h2 := pair-h2[0] as MemorySocket_
  s-h2 := pair-h2[1] as MemorySocket_
  harness.raw-server.enqueue s-h2
  ss-h2 := harness.tls-server.accept
  err-h2 := monitor.Latch
  task::
    e := catch: ss-h2.in.read
    err-h2.set e
  res-h2 := run-client-handshake c-h2
  // Send a 2-byte fragment of KeyUpdate followed by ApplicationData (violates RFC 8446 §5.1).
  res-h2.writer.write-encrypted #[HS-KEY-UPDATE, 0] --content-type=RECORD-TYPE-HANDSHAKE
  res-h2.writer.write-encrypted "data".to-byte-array --content-type=RECORD-TYPE-APPLICATION-DATA
  caught-h2 := err-h2.get
  expect (caught-h2 is TlsAlertException)
  expect-equals ALERT-UNEXPECTED-MESSAGE (caught-h2 as TlsAlertException).description

  // H2.2: Trailing handshake byte after KeyUpdate inside same record rejected.
  pair-h2b := MemorySocket_.pair
  c-h2b := pair-h2b[0] as MemorySocket_
  s-h2b := pair-h2b[1] as MemorySocket_
  harness.raw-server.enqueue s-h2b
  ss-h2b := harness.tls-server.accept
  err-h2b := monitor.Latch
  task::
    e := catch: ss-h2b.in.read
    err-h2b.set e
  res-h2b := run-client-handshake c-h2b
  res-h2b.writer.write-encrypted #[HS-KEY-UPDATE, 0, 0, 1, 0, HS-KEY-UPDATE] --content-type=RECORD-TYPE-HANDSHAKE
  caught-h2b := err-h2b.get
  expect (caught-h2b is TlsAlertException)
  expect-equals ALERT-UNEXPECTED-MESSAGE (caught-h2b as TlsAlertException).description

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

test-security-audit-regressions:
  harness := TestServerHarness_ --handshake-timeout=(Duration --ms=2000)

  // TLS-04: CertificateVerify rejects ECDSA curve/scheme mismatch (P-384 SPKI with 0x0403).
  p384-kp := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  cv-err := catch:
    verify-server-certificate-verify
        #[0x04, 0x03, 0x00, 0x04, 0x30, 0x02, 0x00, 0x00]
        --leaf-spki-der=p384-kp.public-key.der
        --transcript-hash=(ByteArray 32)
        --offered-schemes=[SIGNATURE-ECDSA-SECP256R1-SHA256, SIGNATURE-ECDSA-SECP384R1-SHA384]
  expect (cv-err is TlsAlertException)
  expect-equals ALERT-DECRYPT-ERROR (cv-err as TlsAlertException).description

  // TLS-06: ClientSessionTicket clamps lifetime to 7 days (604800s) and treats 0s as invalid.
  t-long := ClientSessionTicket
      --server-name="example.com"
      --suite=TLS-AES-256-GCM-SHA384
      --ticket=#[1, 2, 3]
      --psk=(ByteArray 48: 0xaa)
      --ticket-age-add=0
      --lifetime-s=9_999_999
  expect-equals 604_800 t-long.lifetime-s
  expect t-long.is-valid
  t-zero := ClientSessionTicket
      --server-name="example.com"
      --suite=TLS-AES-256-GCM-SHA384
      --ticket=#[1, 2, 3]
      --psk=(ByteArray 48: 0xbb)
      --ticket-age-add=0
      --lifetime-s=0
  expect-equals 0 t-zero.lifetime-s
  expect-not t-zero.is-valid

  // TLS-07: Blocking TCP write on one handshake does not starve concurrent handshake (max-concurrent-handshakes=1).
  pair-stall := MemorySocket_.pair
  c-stall := pair-stall[0] as MemorySocket_
  s-stall := pair-stall[1] as MemorySocket_
  stall-latch := monitor.Latch
  s-stall.stall-write-latch = stall-latch
  s-stall.stall-on-write-call = 1
  harness.raw-server.enqueue s-stall
  ss-stall := harness.tls-server.accept
  stall-task-done := monitor.Latch
  task::
    catch: ss-stall.in.read
    stall-task-done.set true
  eph-stall := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  ch-stall := build-test-client-hello --key-shares=[[GROUP-SECP384R1, (encode-ecdh-key-share GROUP-SECP384R1 eph-stall)]]
  (RecordWriter c-stall.out TLS-AES-256-GCM-SHA384).write-plaintext-handshake ch-stall
  sleep --ms=20

  // Second handshake must complete promptly while first is stalled on raw socket write!
  pair-fast := MemorySocket_.pair
  c-fast := pair-fast[0] as MemorySocket_
  s-fast := pair-fast[1] as MemorySocket_
  harness.raw-server.enqueue s-fast
  ss-fast := harness.tls-server.accept
  fast-done := monitor.Latch
  task::
    expect-equals "fast-ok" ss-fast.in.read-string
    ss-fast.out.write "fast-ack"
    ss-fast.close
    fast-done.set true
  res-fast := run-client-handshake c-fast
  res-fast.writer.write-encrypted "fast-ok".to-byte-array
  expect-equals "fast-ack" res-fast.reader.read-encrypted.read-all.to-string
  res-fast.writer.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
  expect fast-done.get

  stall-latch.set true
  c-stall.close
  s-stall.close
  stall-task-done.get

  // TLS-09a: ClientHello2 changing SNI after HRR rejected with ALERT-ILLEGAL-PARAMETER.
  pair-hrr-sni := MemorySocket_.pair
  c-hrr-sni := pair-hrr-sni[0] as MemorySocket_
  s-hrr-sni := pair-hrr-sni[1] as MemorySocket_
  harness.raw-server.enqueue s-hrr-sni
  ss-hrr-sni := harness.tls-server.accept
  hrr-sni-err := monitor.Latch
  task::
    hrr-sni-err.set (catch: ss-hrr-sni.in.read)
  rw-hrr := RecordWriter c-hrr-sni.out TLS-AES-256-GCM-SHA384
  sid-hrr := crypto.random --size=32
  ch1-sni := build-test-client-hello
      --session-id=sid-hrr
      --sni="first.local"
      --groups=[0x001d, GROUP-SECP384R1]
      --key-shares=[[0x001d, ByteArray 32: 0x33]]
  rw-hrr.write-plaintext-handshake ch1-sni
  read-plaintext-server-hello c-hrr-sni.in
  c-hrr-sni.in.read-bytes 6  // CCS
  eph-hrr := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  ch2-sni := build-test-client-hello
      --session-id=sid-hrr
      --sni="second.local"
      --groups=[0x001d, GROUP-SECP384R1]
      --key-shares=[[GROUP-SECP384R1, (encode-ecdh-key-share GROUP-SECP384R1 eph-hrr)]]
  rw-hrr.write-change-cipher-spec
  rw-hrr.write-plaintext-handshake ch2-sni
  caught-hrr-sni := hrr-sni-err.get
  expect (caught-hrr-sni is TlsAlertException)
  expect-equals ALERT-ILLEGAL-PARAMETER (caught-hrr-sni as TlsAlertException).description

  // TLS-09b: Server accepts client Finished fragmented across two encrypted TLS records.
  pair-frag := MemorySocket_.pair
  c-frag := pair-frag[0] as MemorySocket_
  s-frag := pair-frag[1] as MemorySocket_
  harness.raw-server.enqueue s-frag
  ss-frag := harness.tls-server.accept
  frag-done := monitor.Latch
  task::
    expect-equals "frag-fin-ok" ss-frag.in.read-string
    ss-frag.close
    frag-done.set true

  suite := TLS-AES-256-GCM-SHA384
  ks-f := KeySchedule suite
  rw-f := RecordWriter c-frag.out suite
  rr-f := RecordReader c-frag.in suite
  rr-f.allow-ccs = true
  eph-f := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  ch-f := build-test-client-hello --groups=[GROUP-SECP384R1] --key-shares=[[GROUP-SECP384R1, (encode-ecdh-key-share GROUP-SECP384R1 eph-f)]]
  ks-f.add-transcript ch-f
  rw-f.write-plaintext-handshake ch-f
  sh-f := read-plaintext-server-hello c-frag.in
  sh-f-exts := parse-server-hello-extensions sh-f
  server-pt-f := (sh-f-exts[EXT-KEY-SHARE] as ByteArray)[4..]
  shared-f := compute-ecdh-shared-secret GROUP-SECP384R1 eph-f.private-key server-pt-f
  ks-f.add-transcript sh-f
  hs-f := ks-f.derive-handshake-secrets
      --early-secret=(ks-f.derive-early-secret)
      --shared-secret=shared-f
      --server-hello-transcript-hash=ks-f.transcript-hash
  rr-f.set-read-keys (TrafficKeys.from-secret suite hs-f.server-traffic-secret)
  rw-f.set-write-keys (TrafficKeys.from-secret suite hs-f.client-traffic-secret)
  rem-f/ByteArray? := null
  4.repeat:
    msg := read-hs-message rr-f rem-f
    ks-f.add-transcript (msg[1] as ByteArray)
    rem-f = msg[2] ? (msg[2] as ByteArray) : null
  app-f := ks-f.derive-application-secrets
      --handshake-secret=hs-f.handshake-secret
      --server-finished-transcript-hash=ks-f.transcript-hash
  rw-f.write-change-cipher-spec
  c-fin-f := build-finished (ks-f.compute-finished-verify-data --base-key=hs-f.client-traffic-secret --transcript-hash=ks-f.transcript-hash)
  // Split client Finished across 2 records (10 bytes + remaining bytes).
  rw-f.write-encrypted c-fin-f[..10] --content-type=RECORD-TYPE-HANDSHAKE
  rw-f.write-encrypted c-fin-f[10..] --content-type=RECORD-TYPE-HANDSHAKE
  rw-f.set-write-keys (TrafficKeys.from-secret suite app-f.client-traffic-secret)
  rw-f.write-encrypted "frag-fin-ok".to-byte-array
  rw-f.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
  expect frag-done.get

  // TLS-09c: Non-empty CertificateEntry extensions rejected with ALERT-UNSUPPORTED-EXTENSION.
  cert-entry := #[0x01, 0x02, 0x03]
  cert-msg-body := #[
    0x00,  // empty context
    0x00, 0x00, 10,  // cert_list length = 3 + 3 + 2 + 2
    0x00, 0x00, 3,
    0x01, 0x02, 0x03,
    0x00, 0x02,  // non-empty extensions length
    0xaa, 0xbb,
  ]
  cert-hs := ByteArray (4 + cert-msg-body.size)
  cert-hs[0] = HS-CERTIFICATE
  cert-hs[3] = cert-msg-body.size
  cert-hs.replace 4 cert-msg-body
  supplied := false
  hs-cert-r := HandshakeReader (::
    if supplied: null
    else:
      supplied = true
      cert-hs
  )
  hdr-c := parse-handshake-header hs-cert-r --expected-type=HS-CERTIFICATE
  cert-ext-err := catch: parse-certificate-message-body hs-cert-r hdr-c.end-offset
  expect (cert-ext-err is TlsAlertException)
  expect-equals ALERT-UNSUPPORTED-EXTENSION (cert-ext-err as TlsAlertException).description

expect-alert expected-desc/int [block] -> none:
  err := catch: block.call
  expect (err is TlsAlertException)
  expect-equals expected-desc (err as TlsAlertException).description

main:
  test-certificate-validation-p256-and-mismatch
  test-1rtt-key-update-resumption-and-corking
  test-hrr-2rtt-and-unknown-ticket-fallback
  test-m2-multi-suite-negotiation
  test-h1-h2-h4-m3-hardening
  test-negative-alerts-and-empty-eof
  test-security-audit-regressions
  print "handshake-pipe-test: ALL PASSED"
