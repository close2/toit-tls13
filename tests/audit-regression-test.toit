// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
Regression tests for the toit-tls13 security, memory, and reliability audit
  (T1-T9, R1, M1, flush, and client-side negative handshake cases).
*/

import crypto
import crypto.ec show EcKey EcKeyPair
import crypto.rsa show RsaKey
import expect show *
import io
import io show BIG-ENDIAN
import monitor
import net
import net.tcp

import ..src.certificate show CERTIFICATE-VERIFY-PAD
import ..src.constants
import ..src.der
import ..src.handshake-codec
import ..src.key-schedule
import ..src.record
import ..src.rsa-pss
import ..src.ticket
import ..src.tls13
import ..src.trust-roots show WEB-PKI-TRUST-ANCHORS
import ..src.x509
import .test-helpers

main:
  test-t1-max-pending-handshakes
  test-t2-rsa-pss-synthetic-negatives
  test-t4-ephemeral-key-cache-rotation
  test-t6-t7-t8-x509-and-sni
  test-t9-tickets-and-config-validation
  test-r1-blocked-write-close-and-fatal-alert
  test-r1-deferred-key-update
  test-m1-max-fragment-length
  test-cork-out-flush
  test-client-negative-handshakes
  test-audit-round2-fixes
  print "audit-regression-test: ALL PASSED"

// ---------------------------------------------------------------------------
// Shared test helpers.

class OneShotTcpServer_ implements tcp.ServerSocket:
  sock_/tcp.Socket? := ?

  constructor .sock_:

  accept -> tcp.Socket:
    s := sock_
    if not s: throw "NOT_CONNECTED"
    sock_ = null
    return s

  local-address -> net.SocketAddress:
    return net.SocketAddress (net.IpAddress.parse "127.0.0.1") 443

  close -> none:
    sock_ = null

wrap-server-socket_ raw/tcp.Socket config/ServerConfig -> Socket:
  srv := ServerSocket (OneShotTcpServer_ raw) config
  return srv.accept as Socket

expect-alert expected-desc/int [block] -> none:
  err := catch:
    block.call
  expect err != null
  expect err is TlsAlertException
  expect-equals expected-desc (err as TlsAlertException).description

expect-throws-prefix prefix/string [block] -> none:
  err := catch:
    block.call
  expect err != null
  expect ((err is string) and (err as string).starts-with prefix)

make-server-cert-and-anchor
    --subject-cn/string="test.local"
    --dns-names/List=["test.local"]
    --ip-addresses/List=[] -> List:
  ca-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  ca-der := make-test-certificate
      --subject-key=ca-key
      --subject-cn="Test Root CA"
      --is-ca=true
      --serial=1
  leaf-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  leaf-der := make-test-certificate
      --subject-key=leaf-key
      --issuer-key=ca-key
      --subject-cn=subject-cn
      --issuer-cn="Test Root CA"
      --dns-names=dns-names
      --ip-addresses=ip-addresses
      --serial=2
  chain := CertificateChain --certificates=[leaf-der] --private-key=leaf-key.private-key
  anchor := TrustAnchor.from-der ca-der
  return [chain, anchor, leaf-key, leaf-der, ca-der]

encode-ext_ ext-type/int payload/ByteArray -> ByteArray:
  out := ByteArray (4 + payload.size)
  BIG-ENDIAN.put-uint16 out 0 ext-type
  BIG-ENDIAN.put-uint16 out 2 payload.size
  out.replace 4 payload
  return out

build-raw-server-hello_
    --random/ByteArray
    --session-id/ByteArray
    --suite-id/int
    --extensions/List -> ByteArray:
  exts := io.Buffer
  extensions.do: exts.write (it as ByteArray)
  ext-bytes := exts.bytes

  body := io.Buffer
  body.big-endian.write-uint16 TLS-VERSION-12
  body.write random
  body.write-byte session-id.size
  body.write session-id
  body.big-endian.write-uint16 suite-id
  body.write-byte 0
  body.big-endian.write-uint16 ext-bytes.size
  body.write ext-bytes
  return encode-handshake-message HS-SERVER-HELLO body.bytes

build-raw-encrypted-extensions_ extensions/List -> ByteArray:
  exts := io.Buffer
  extensions.do: exts.write (it as ByteArray)
  ext-bytes := exts.bytes
  body := ByteArray (2 + ext-bytes.size)
  BIG-ENDIAN.put-uint16 body 0 ext-bytes.size
  body.replace 2 ext-bytes
  return encode-handshake-message HS-ENCRYPTED-EXTENSIONS body

build-raw-certificate_ certs/List --context/ByteArray=#[] -> ByteArray:
  list-buf := io.Buffer
  certs.do: | item |
    der := item as ByteArray
    len-buf := ByteArray 3
    BIG-ENDIAN.put-uint24 len-buf 0 der.size
    list-buf.write len-buf
    list-buf.write der
    list-buf.big-endian.write-uint16 0
  list-bytes := list-buf.bytes
  body := io.Buffer
  body.write-byte context.size
  body.write context
  len-buf := ByteArray 3
  BIG-ENDIAN.put-uint24 len-buf 0 list-bytes.size
  body.write len-buf
  body.write list-bytes
  return encode-handshake-message HS-CERTIFICATE body.bytes

build-raw-certificate-request_ --context/ByteArray=#[] --extensions/List=[] -> ByteArray:
  exts := io.Buffer
  extensions.do: exts.write (it as ByteArray)
  ext-bytes := exts.bytes
  body := io.Buffer
  body.write-byte context.size
  body.write context
  body.big-endian.write-uint16 ext-bytes.size
  body.write ext-bytes
  return encode-handshake-message HS-CERTIFICATE-REQUEST body.bytes

ext-supported-versions-13_ -> ByteArray:
  return encode-ext_ EXT-SUPPORTED-VERSIONS #[0x03, 0x04]

ext-key-share-server_ group-id/int point/ByteArray -> ByteArray:
  payload := ByteArray (4 + point.size)
  BIG-ENDIAN.put-uint16 payload 0 group-id
  BIG-ENDIAN.put-uint16 payload 2 point.size
  payload.replace 4 point
  return encode-ext_ EXT-KEY-SHARE payload

ext-key-share-hrr_ group-id/int -> ByteArray:
  payload := ByteArray 2
  BIG-ENDIAN.put-uint16 payload 0 group-id
  return encode-ext_ EXT-KEY-SHARE payload

ext-cookie_ cookie/ByteArray -> ByteArray:
  payload := ByteArray (2 + cookie.size)
  BIG-ENDIAN.put-uint16 payload 0 cookie.size
  payload.replace 2 cookie
  return encode-ext_ EXT-COOKIE payload

ext-alpn_ proto/string -> ByteArray:
  p := proto.to-byte-array
  payload := ByteArray (2 + 1 + p.size)
  BIG-ENDIAN.put-uint16 payload 0 (1 + p.size)
  payload[2] = p.size
  payload.replace 3 p
  return encode-ext_ EXT-ALPN payload

ext-rsl_ limit/int -> ByteArray:
  payload := ByteArray 2
  BIG-ENDIAN.put-uint16 payload 0 limit
  return encode-ext_ EXT-RECORD-SIZE-LIMIT payload

ext-mfl_ code/int -> ByteArray:
  return encode-ext_ EXT-MAX-FRAGMENT-LENGTH #[code]

/** Reads a single plaintext ClientHello handshake message from $sock. */
read-client-hello-raw_ sock/TestSocket -> ByteArray:
  rr := RecordReader sock.in TLS-AES-128-GCM-SHA256
  chunk := rr.read-plaintext-handshake-chunk
  expect chunk != null
  bytes := chunk as ByteArray
  expect bytes.size >= 4
  expect-equals HS-CLIENT-HELLO bytes[0]
  total := 4 + (BIG-ENDIAN.uint24 bytes 1)
  buf := io.Buffer
  buf.write bytes
  while buf.size < total:
    more := rr.read-plaintext-handshake-chunk
    expect more != null
    buf.write (more as ByteArray)
  return buf.bytes

/** Minimal extraction of session-id and extensions from a raw ClientHello message. */
class RawClientHelloInfo_:
  session-id/ByteArray
  extensions/Map  // ext-type -> ByteArray payload
  key-shares/Map  // group-id -> ByteArray point
  raw-bytes/ByteArray

  constructor .raw-bytes .session-id .extensions .key-shares:

parse-raw-client-hello_ msg/ByteArray -> RawClientHelloInfo_:
  // msg[0..4] is handshake header; msg[4..6] legacy_version; msg[6..38] random.
  pos := 38
  sid-len := msg[pos++]
  sid := msg[pos..pos + sid-len]
  pos += sid-len
  suites-len := BIG-ENDIAN.uint16 msg pos
  pos += 2 + suites-len
  comp-len := msg[pos++]
  pos += comp-len
  exts-len := BIG-ENDIAN.uint16 msg pos
  pos += 2
  exts-end := pos + exts-len
  exts := {:}
  key-shares := {:}
  while pos < exts-end:
    et := BIG-ENDIAN.uint16 msg pos
    el := BIG-ENDIAN.uint16 msg (pos + 2)
    pos += 4
    payload := msg[pos..pos + el]
    pos += el
    exts[et] = payload
    if et == EXT-KEY-SHARE:
      ks-len := BIG-ENDIAN.uint16 payload 0
      kpos := 2
      while kpos < 2 + ks-len:
        gid := BIG-ENDIAN.uint16 payload kpos
        plen := BIG-ENDIAN.uint16 payload (kpos + 2)
        key-shares[gid] = payload[kpos + 4..kpos + 4 + plen]
        kpos += 4 + plen
  return RawClientHelloInfo_ msg sid exts key-shares

/**
Runs a complete in-memory TLS 1.3 client + server handshake, returning
  `[client-tls, server-tls, client-raw, server-raw]`.
*/
connected-tls-pair
    --server-config/ServerConfig
    --client-config/ClientConfig
    --server-name/string="test.local" -> List:
  pair := TestSocket.pair
  c-raw := pair[0] as TestSocket
  s-raw := pair[1] as TestSocket
  c-tls := Socket.client c-raw --config=client-config --server-name=server-name
  s-tls := wrap-server-socket_ s-raw server-config

  s-done := monitor.Latch
  task::
    err := catch: s-tls.handshake
    s-done.set err
  c-tls.handshake
  s-err := s-done.get
  expect s-err == null
  return [c-tls, s-tls, c-raw, s-raw]

// ---------------------------------------------------------------------------
// T1: max-pending-handshakes cap.

test-t1-max-pending-handshakes -> none:
  bundle := make-server-cert-and-anchor
  chain := bundle[0] as CertificateChain
  anchor := bundle[1] as TrustAnchor

  // Invalid max-pending-handshakes < 1 is rejected.
  expect-throws-prefix "INVALID_ARGUMENT":
    ServerConfig --certificate=chain --max-pending-handshakes=0

  srv-cfg := ServerConfig
      --certificate=chain
      --max-pending-handshakes=2
      --handshake-timeout=(Duration --s=5)
  expect-equals 0 srv-cfg.pending-handshakes

  // Start 2 stalled handshakes (clients never send ClientHello).
  p1 := TestSocket.pair
  p2 := TestSocket.pair
  s1 := wrap-server-socket_ (p1[1] as TestSocket) srv-cfg
  s2 := wrap-server-socket_ (p2[1] as TestSocket) srv-cfg
  d1 := monitor.Latch
  d2 := monitor.Latch
  task:: d1.set (catch: s1.handshake)
  task:: d2.set (catch: s2.handshake)

  // Wait until both handshakes are active.
  deadline := Time.monotonic-us + 1_000_000
  while srv-cfg.pending-handshakes < 2 and Time.monotonic-us < deadline:
    sleep --ms=5
  expect-equals 2 srv-cfg.pending-handshakes

  // 3rd handshake via .handshake throws TOO_MANY_PENDING_HANDSHAKES immediately.
  p3 := TestSocket.pair
  s3 := wrap-server-socket_ (p3[1] as TestSocket) srv-cfg
  t0 := Time.monotonic-us
  err3 := catch: s3.handshake
  elapsed-ms := (Time.monotonic-us - t0) / 1000
  expect-equals "TOO_MANY_PENDING_HANDSHAKES" err3
  expect elapsed-ms < 500
  expect (p3[1] as TestSocket).closed_
  expect-equals 2 srv-cfg.pending-handshakes

  // 4th handshake via lazy .in.read returns null immediately without blocking.
  p4 := TestSocket.pair
  s4 := wrap-server-socket_ (p4[1] as TestSocket) srv-cfg
  t1 := Time.monotonic-us
  res4 := s4.in.read
  elapsed4-ms := (Time.monotonic-us - t1) / 1000
  expect res4 == null
  expect elapsed4-ms < 500
  expect (p4[1] as TestSocket).closed_

  // Close the 2 stalled clients and confirm pending count drops to 0.
  (p1[0] as TestSocket).close
  (p2[0] as TestSocket).close
  d1.get
  d2.get
  expect-equals 0 srv-cfg.pending-handshakes

  // A subsequent real handshake now succeeds.
  cli-cfg := ClientConfig --trust-roots=[anchor]
  conns := connected-tls-pair --server-config=srv-cfg --client-config=cli-cfg
  (conns[0] as Socket).close
  (conns[1] as Socket).close
  expect-equals 0 srv-cfg.pending-handshakes

// ---------------------------------------------------------------------------
// T2: synthetic RSA-PSS negatives (exponent cap, odd/even, size bounds, s >= n, zero/one s).

der-unsigned-int_ bytes/ByteArray -> ByteArray:
  if (bytes[0] & 0x80) != 0:
    padded := ByteArray (bytes.size + 1)
    padded.replace 1 bytes
    return der-tlv 0x02 padded
  return der-tlv 0x02 bytes

build-rsa-spki_ modulus/ByteArray exponent/ByteArray -> ByteArray:
  alg := der-seq [der-tlv 0x06 OID-RSA-ENCRYPTION, DER-NULL]
  pk := der-seq [der-unsigned-int_ modulus, der-unsigned-int_ exponent]
  bit-string := der-tlv 0x03 (der-concat [#[0x00], pk])
  return der-seq [alg, bit-string]

test-t2-rsa-pss-synthetic-negatives -> none:
  // Build a valid-looking 2048-bit odd modulus (MSB set, LSB set).
  valid-n := ByteArray 256: 0x55
  valid-n[0] = 0xc3
  valid-n[255] = 0x55  // odd

  // Exponent at exact limit 2^17 + 1 (0x020001) is accepted.
  spki-max-e := build-rsa-spki_ valid-n #[0x02, 0x00, 0x01]
  parsed-max := RsaPublicKey.from-spki spki-max-e
  expect parsed-max != null
  expect-equals 2048 parsed-max.mod-bits

  // Exponent > 2^17 + 1 (e.g. 0x020003 and 33-bit 0x0100000001) is rejected.
  expect (RsaPublicKey.from-spki (build-rsa-spki_ valid-n #[0x02, 0x00, 0x03])) == null
  expect (RsaPublicKey.from-spki (build-rsa-spki_ valid-n #[0x01, 0x00, 0x00, 0x00, 0x01])) == null

  // Even exponents and e < 3 are rejected.
  expect (RsaPublicKey.from-spki (build-rsa-spki_ valid-n #[0x01])) == null
  expect (RsaPublicKey.from-spki (build-rsa-spki_ valid-n #[0x02])) == null
  expect (RsaPublicKey.from-spki (build-rsa-spki_ valid-n #[0x01, 0x00, 0x00])) == null

  // Even modulus is rejected.
  even-n := valid-n.copy
  even-n[255] = 0x54
  expect (RsaPublicKey.from-spki (build-rsa-spki_ even-n #[0x01, 0x00, 0x01])) == null

  // Undersized (1024-bit) and oversized (4104-bit) moduli are rejected.
  small-n := ByteArray 128: 0x81
  expect (RsaPublicKey.from-spki (build-rsa-spki_ small-n #[0x01, 0x00, 0x01])) == null
  big-n := ByteArray 513: 0x81
  expect (RsaPublicKey.from-spki (build-rsa-spki_ big-n #[0x01, 0x00, 0x01])) == null

  // Structured signature negatives against valid SPKI (e = 65537).
  spki-65537 := build-rsa-spki_ valid-n #[0x01, 0x00, 0x01]
  msg := "hello rsa-pss".to-byte-array

  // s == n and s > n must return false.
  expect-not (verify-rsa-pss spki-65537 msg valid-n --hash-bits=256)
  sig-gt-n := ByteArray 256: 0xff
  expect-not (verify-rsa-pss spki-65537 msg sig-gt-n --hash-bits=256)

  // Wrong signature lengths.
  expect-not (verify-rsa-pss spki-65537 msg (ByteArray 255) --hash-bits=256)
  expect-not (verify-rsa-pss spki-65537 msg (ByteArray 257) --hash-bits=256)

  // Edge values s == 0 and s == 1 exercise bignum.mod-exp with minimal-length outputs.
  expect-not (verify-rsa-pss spki-65537 msg (ByteArray 256) --hash-bits=256)
  sig-one := ByteArray 256
  sig-one[255] = 1
  expect-not (verify-rsa-pss spki-65537 msg sig-one --hash-bits=256)

// ---------------------------------------------------------------------------
// T4: ephemeral-key cache rotation with max-concurrent-handshakes > 1.

test-t4-ephemeral-key-cache-rotation -> none:
  bundle := make-server-cert-and-anchor
  chain := bundle[0] as CertificateChain
  anchor := bundle[1] as TrustAnchor

  srv-cfg := ServerConfig
      --certificate=chain
      --max-concurrent-handshakes=2
      --ephemeral-key-ttl=(Duration --ms=25)

  k1 := srv-cfg.acquire-ephemeral-key-pair
  k1-der := k1.private-key.der.copy
  // Same key within TTL.
  expect-equals k1-der srv-cfg.acquire-ephemeral-key-pair.private-key.der

  sleep --ms=40
  k2 := srv-cfg.acquire-ephemeral-key-pair
  expect k2 != k1
  // Old key was NOT zeroed in place, so an in-flight handshake still works.
  expect-equals k1-der k1.private-key.der
  peer := generate-ecdh-key-pair GROUP-SECP384R1
  shared := compute-ecdh-shared-secret GROUP-SECP384R1 k1.private-key (encode-ecdh-key-share GROUP-SECP384R1 peer)
  expect-equals 48 shared.size

  // Two concurrent handshakes across a TTL boundary both succeed.
  cli-cfg := ClientConfig --trust-roots=[anchor]
  l1 := monitor.Latch
  l2 := monitor.Latch
  task::
    err := catch:
      conns := connected-tls-pair --server-config=srv-cfg --client-config=cli-cfg
      (conns[0] as Socket).close
      (conns[1] as Socket).close
    l1.set err
  task::
    sleep --ms=30
    err := catch:
      conns := connected-tls-pair --server-config=srv-cfg --client-config=cli-cfg
      (conns[0] as Socket).close
      (conns[1] as Socket).close
    l2.set err
  expect l1.get == null
  expect l2.get == null

// ---------------------------------------------------------------------------
// T6/T7/T8: signature_algorithms_cert, IPv6 SAN & no SNI, trailing-dot/uppercase,
// pathLenConstraint with 2 intermediates, and lazy chain parsing past anchor.

test-t6-t7-t8-x509-and-sni -> none:
  now := Time.now.s-since-epoch
  root-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  root-der := make-test-certificate
      --subject-key=root-key
      --subject-cn="Audit Root CA"
      --is-ca=true
      --serial=1
  root-anchor := TrustAnchor.from-der root-der

  // --- T7: IPv6 SAN matching, trailing dot, uppercase hostname ---
  ipv6-doc := #[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
  ipv6-loop := #[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
  ipv6-v4mapped := #[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1]
  leaf-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP256R1
  leaf-der := make-test-certificate
      --subject-key=leaf-key
      --issuer-key=root-key
      --subject-cn="Api.Example.COM"
      --issuer-cn="Audit Root CA"
      --dns-names=["Api.Example.COM", "*.Wild.Example.ORG"]
      --ip-addresses=[ipv6-doc, ipv6-loop, ipv6-v4mapped]
      --serial=2

  // IPv6 literals match in compressed, full, bracketed, and v4-mapped forms.
  verify-certificate-chain [leaf-der] --server-name="2001:db8::1" --trust-roots=[root-anchor] --now-epoch-s=now
  verify-certificate-chain [leaf-der] --server-name="[2001:db8::1]" --trust-roots=[root-anchor] --now-epoch-s=now
  verify-certificate-chain [leaf-der] --server-name="2001:0db8:0000:0000:0000:0000:0000:0001" --trust-roots=[root-anchor] --now-epoch-s=now
  verify-certificate-chain [leaf-der] --server-name="::1" --trust-roots=[root-anchor] --now-epoch-s=now
  verify-certificate-chain [leaf-der] --server-name="[::1]" --trust-roots=[root-anchor] --now-epoch-s=now
  verify-certificate-chain [leaf-der] --server-name="::ffff:192.0.2.1" --trust-roots=[root-anchor] --now-epoch-s=now
  expect-alert ALERT-BAD-CERTIFICATE:
    verify-certificate-chain [leaf-der] --server-name="2001:db8::2" --trust-roots=[root-anchor] --now-epoch-s=now

  // Uppercase and trailing-dot DNS matching.
  verify-certificate-chain [leaf-der] --server-name="API.EXAMPLE.COM" --trust-roots=[root-anchor] --now-epoch-s=now
  verify-certificate-chain [leaf-der] --server-name="api.example.com." --trust-roots=[root-anchor] --now-epoch-s=now
  verify-certificate-chain [leaf-der] --server-name="API.Example.Com." --trust-roots=[root-anchor] --now-epoch-s=now
  verify-certificate-chain [leaf-der] --server-name="SUB.WILD.EXAMPLE.ORG." --trust-roots=[root-anchor] --now-epoch-s=now

  // ClientHello SNI & signature_algorithms_cert checks (T6 + T7).
  // 1) IPv6 literal must NOT send SNI; signature_algorithms_cert includes RSA PKCS#1.
  ["2001:db8::1", "[2001:db8::1]"].do: | ip-name/string |
    pair := TestSocket.pair
    c-raw := pair[0] as TestSocket
    s-raw := pair[1] as TestSocket
    cli-cfg := ClientConfig --trust-roots=[root-anchor]
    c-tls := Socket.client c-raw --config=cli-cfg --server-name=ip-name
    done := monitor.Latch
    task:: done.set (catch: c-tls.handshake)
    ch-msg := read-client-hello-raw_ s-raw
    ch := parse-raw-client-hello_ ch-msg
    expect-not (ch.extensions.contains EXT-SERVER-NAME)
    // Without signature_algorithms_cert, signature_algorithms applies to
    // certificates too (RFC 8446 Section 4.2.3). With the TLS 1.2 fallback
    // both lists are equal, so the client omits the redundant one.
    sac := (ch.extensions.get EXT-SIGNATURE-ALGORITHMS-CERT
        --if-absent=: ch.extensions[EXT-SIGNATURE-ALGORITHMS]) as ByteArray
    schemes := []
    list-len := BIG-ENDIAN.uint16 sac 0
    (list-len / 2).repeat: schemes.add (BIG-ENDIAN.uint16 sac (2 + it * 2))
    expect (schemes.contains SIGNATURE-RSA-PKCS1-SHA256)
    expect (schemes.contains SIGNATURE-RSA-PKCS1-SHA384)
    expect (schemes.contains SIGNATURE-RSA-PKCS1-SHA512)
    s-raw.close
    done.get

  // 2) Trailing dot is stripped from SNI in ClientHello.
  pair-dot := TestSocket.pair
  c-dot := Socket.client (pair-dot[0] as TestSocket) --config=(ClientConfig --trust-roots=[root-anchor]) --server-name="api.example.com."
  done-dot := monitor.Latch
  task:: done-dot.set (catch: c-dot.handshake)
  ch-dot := parse-raw-client-hello_ (read-client-hello-raw_ (pair-dot[1] as TestSocket))
  expect (ch-dot.extensions.contains EXT-SERVER-NAME)
  sni-ext := ch-dot.extensions[EXT-SERVER-NAME] as ByteArray
  // server_name_list_len(2) + name_type(1) + host_len(2) + host
  host-len := BIG-ENDIAN.uint16 sni-ext 3
  expect-equals "api.example.com" sni-ext[5..5 + host-len].to-string
  (pair-dot[1] as TestSocket).close
  done-dot.get

  // --- T8: pathLenConstraint with 2 intermediates ---
  int1-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  int2-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  leaf2-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP256R1

  // Inter1 has pathLenConstraint=0 -> Inter2 beneath it violates pathLen.
  int1-p0 := make-test-certificate
      --subject-key=int1-key
      --issuer-key=root-key
      --subject-cn="Inter 1 (p0)"
      --issuer-cn="Audit Root CA"
      --is-ca=true
      --path-len=0
      --serial=10
  int2-under-p0 := make-test-certificate
      --subject-key=int2-key
      --issuer-key=int1-key
      --subject-cn="Inter 2"
      --issuer-cn="Inter 1 (p0)"
      --is-ca=true
      --path-len=0
      --serial=11
  leaf-under-p0 := make-test-certificate
      --subject-key=leaf2-key
      --issuer-key=int2-key
      --subject-cn="deep.example.com"
      --issuer-cn="Inter 2"
      --dns-names=["deep.example.com"]
      --serial=12

  expect-alert ALERT-BAD-CERTIFICATE:
    verify-certificate-chain [leaf-under-p0, int2-under-p0, int1-p0]
        --server-name="deep.example.com"
        --trust-roots=[root-anchor]
        --now-epoch-s=now

  // Inter1 with pathLenConstraint=1 allows Inter2 (pathLen=0) -> Leaf.
  int1-p1 := make-test-certificate
      --subject-key=int1-key
      --issuer-key=root-key
      --subject-cn="Inter 1 (p1)"
      --issuer-cn="Audit Root CA"
      --is-ca=true
      --path-len=1
      --serial=13
  int2-under-p1 := make-test-certificate
      --subject-key=int2-key
      --issuer-key=int1-key
      --subject-cn="Inter 2"
      --issuer-cn="Inter 1 (p1)"
      --is-ca=true
      --path-len=0
      --serial=14
  leaf-under-p1 := make-test-certificate
      --subject-key=leaf2-key
      --issuer-key=int2-key
      --subject-cn="deep.example.com"
      --issuer-cn="Inter 2"
      --dns-names=["deep.example.com"]
      --serial=15

  verify-certificate-chain [leaf-under-p1, int2-under-p1, int1-p1]
      --server-name="deep.example.com"
      --trust-roots=[root-anchor]
      --now-epoch-s=now

  // --- T8: extra unparseable cert past trust anchor succeeds (lazy parsing) ---
  garbage-cert := #[0xff, 0x00, 0xde, 0xad, 0xbe, 0xef]
  verify-certificate-chain [leaf-der, garbage-cert]
      --server-name="api.example.com"
      --trust-roots=[root-anchor]
      --now-epoch-s=now
  verify-certificate-chain [leaf-under-p1, int2-under-p1, int1-p1, garbage-cert]
      --server-name="deep.example.com"
      --trust-roots=[root-anchor]
      --now-epoch-s=now

// ---------------------------------------------------------------------------
// T9: tickets bound to SNI/ALPN, key-id validation, CertificateRequest
// signature_algorithms, spki-pins validation, ClientConfig validation, unsolicited cookie.

test-t9-tickets-and-config-validation -> none:
  // 1) TicketSealer SNI/ALPN binding and key-id validation.
  sealer := TicketSealer
  psk := crypto.random --size=48
  bind-a := TicketSealer.binding --server-name="a.example.com" --alpn="h2"
  bind-a-upper := TicketSealer.binding --server-name="A.EXAMPLE.COM" --alpn="h2"
  bind-b := TicketSealer.binding --server-name="b.example.com" --alpn="h2"
  bind-h1 := TicketSealer.binding --server-name="a.example.com" --alpn="http/1.1"
  bind-none := TicketSealer.binding --server-name=null --alpn=null

  ticket := sealer.seal
      --cipher-suite-id=TLS-AES-256-GCM-SHA384.id
      --resumption-psk=psk
      --binding=bind-a
  expect (sealer.open ticket --max-lifetime=(Duration --m=5) --binding=bind-a) != null
  expect (sealer.open ticket --max-lifetime=(Duration --m=5) --binding=bind-a-upper) != null
  expect (sealer.open ticket --max-lifetime=(Duration --m=5) --binding=bind-b) == null
  expect (sealer.open ticket --max-lifetime=(Duration --m=5) --binding=bind-h1) == null
  expect (sealer.open ticket --max-lifetime=(Duration --m=5) --binding=bind-none) == null

  // Mutating cleartext key-id byte 0 causes immediate rejection.
  bad-kid := ticket.copy
  bad-kid[0] = (bad-kid[0] + 1) & 0xff
  expect (sealer.open bad-kid --max-lifetime=(Duration --m=5) --binding=bind-a) == null

  // Key rotation retains 1 previous key-id and retires after 2 rotations.
  sleep --ms=15
  ticket-epoch1 := sealer.seal
      --cipher-suite-id=TLS-AES-256-GCM-SHA384.id
      --resumption-psk=psk
      --rotation-interval=(Duration --ms=10)
      --binding=bind-a
  expect ticket-epoch1[0] != ticket[0]
  // Previous epoch ticket still opens.
  expect (sealer.open ticket --max-lifetime=(Duration --m=5) --binding=bind-a) != null
  expect (sealer.open ticket-epoch1 --max-lifetime=(Duration --m=5) --binding=bind-a) != null
  // Second rotation retires epoch 0.
  sleep --ms=15
  ticket-epoch2 := sealer.seal
      --cipher-suite-id=TLS-AES-256-GCM-SHA384.id
      --resumption-psk=psk
      --rotation-interval=(Duration --ms=10)
      --binding=bind-a
  expect (sealer.open ticket --max-lifetime=(Duration --m=5) --binding=bind-a) == null
  expect (sealer.open ticket-epoch1 --max-lifetime=(Duration --m=5) --binding=bind-a) != null
  expect (sealer.open ticket-epoch2 --max-lifetime=(Duration --m=5) --binding=bind-a) != null

  // End-to-end resumption rejects ticket when SNI changes.
  bundle := make-server-cert-and-anchor --dns-names=["a.test", "b.test"]
  chain := bundle[0] as CertificateChain
  anchor := bundle[1] as TrustAnchor
  srv-cfg := ServerConfig --certificate=chain --alpn-protocols=["http/1.1"] --enable-resumption=true

  captured/ClientSessionTicket? := null
  ticket-latch := monitor.Latch
  cli-cfg-1 := ClientConfig
      --trust-roots=[anchor]
      --alpn-protocols=["http/1.1"]
      --preferred-groups=[GROUP-SECP384R1]
      --on-session-ticket=(:: | t/ClientSessionTicket |
        if not captured:
          captured = t
          ticket-latch.set t
      )
  c1-pair := connected-tls-pair --server-config=srv-cfg --client-config=cli-cfg-1 --server-name="a.test"
  // Drive post-handshake read so client receives NewSessionTicket.
  (c1-pair[1] as Socket).out.write "hi"
  expect-equals "hi" (c1-pair[0] as Socket).in.read.to-string
  (c1-pair[0] as Socket).close
  (c1-pair[1] as Socket).close
  got-ticket := ticket-latch.get as ClientSessionTicket

  // Same SNI + ALPN resumes.
  cli-cfg-same := ClientConfig
      --trust-roots=[anchor]
      --alpn-protocols=["http/1.1"]
      --preferred-groups=[GROUP-SECP384R1]
      --session-ticket=got-ticket
  c2-pair := connected-tls-pair --server-config=srv-cfg --client-config=cli-cfg-same --server-name="a.test"
  expect (c2-pair[0] as Socket).session-resumed
  expect (c2-pair[1] as Socket).session-resumed
  (c2-pair[0] as Socket).close
  (c2-pair[1] as Socket).close

  // Re-labeled ticket presented for a DIFFERENT SNI ("b.test") must NOT resume.
  rebound-ticket := ClientSessionTicket
      --server-name="b.test"
      --suite=got-ticket.suite
      --ticket=got-ticket.ticket
      --psk=got-ticket.psk
      --ticket-age-add=got-ticket.ticket-age-add
      --lifetime-s=got-ticket.lifetime-s
      --received-monotonic-us=got-ticket.received-monotonic-us
  cli-cfg-diff := ClientConfig
      --trust-roots=[anchor]
      --alpn-protocols=["http/1.1"]
      --preferred-groups=[GROUP-SECP384R1]
      --session-ticket=rebound-ticket
  c3-pair := connected-tls-pair --server-config=srv-cfg --client-config=cli-cfg-diff --server-name="b.test"
  expect-not (c3-pair[0] as Socket).session-resumed
  expect-not (c3-pair[1] as Socket).session-resumed
  (c3-pair[0] as Socket).close
  (c3-pair[1] as Socket).close

  // 2) CertificateRequest missing signature_algorithms -> ALERT-MISSING-EXTENSION.
  cr-no-sig := build-raw-certificate-request_ --context=#[0x01, 0x02] --extensions=[]
  cr-sent := false
  cr-reader := HandshakeReader (::
    if cr-sent: null
    else:
      cr-sent = true
      cr-no-sig
  )
  cr-hdr := parse-handshake-header cr-reader --expected-type=HS-CERTIFICATE-REQUEST
  expect-alert ALERT-MISSING-EXTENSION:
    parse-certificate-request-body cr-reader cr-hdr.end-offset

  // Duplicate extension in CertificateRequest -> ALERT-ILLEGAL-PARAMETER.
  sig-ext := encode-ext_ EXT-SIGNATURE-ALGORITHMS #[0x00, 0x02, 0x04, 0x03]
  cr-dup := build-raw-certificate-request_ --context=#[] --extensions=[sig-ext, sig-ext]
  cr-dup-sent := false
  cr-dup-reader := HandshakeReader (::
    if cr-dup-sent: null
    else:
      cr-dup-sent = true
      cr-dup
  )
  cr-dup-hdr := parse-handshake-header cr-dup-reader --expected-type=HS-CERTIFICATE-REQUEST
  expect-alert ALERT-ILLEGAL-PARAMETER:
    parse-certificate-request-body cr-dup-reader cr-dup-hdr.end-offset

  // Valid CertificateRequest with signature_algorithms succeeds.
  cr-ok := build-raw-certificate-request_ --context=#[0xaa, 0xbb] --extensions=[sig-ext]
  cr-ok-sent := false
  cr-ok-reader := HandshakeReader (::
    if cr-ok-sent: null
    else:
      cr-ok-sent = true
      cr-ok
  )
  cr-ok-hdr := parse-handshake-header cr-ok-reader --expected-type=HS-CERTIFICATE-REQUEST
  cr-parsed := parse-certificate-request-body cr-ok-reader cr-ok-hdr.end-offset
  expect-equals #[0xaa, 0xbb] cr-parsed.context
  expect-equals [SIGNATURE-ECDSA-SECP256R1-SHA256] cr-parsed.signature-algorithms

  // 3) spki-pins validation (non-32-byte or non-ByteArray throws INVALID_ARGUMENT).
  expect-throws-prefix "INVALID_ARGUMENT":
    ClientConfig --spki-pins=[#[1, 2, 3]]
  expect-throws-prefix "INVALID_ARGUMENT":
    ClientConfig --spki-pins=[ByteArray 31]
  expect-throws-prefix "INVALID_ARGUMENT":
    ClientConfig --spki-pins=["not-bytes"]
  expect-throws-prefix "INVALID_ARGUMENT":
    verify-certificate-chain [bundle[3]] --server-name="a.test" --trust-roots=[] --spki-pins=[#[1, 2, 3]]

  // 4) ClientConfig validation (unsupported group/sig, bad ALPN length, bad suite).
  expect-throws-prefix "INVALID_ARGUMENT":
    ClientConfig --preferred-groups=[0x001d]
  expect-throws-prefix "INVALID_ARGUMENT":
    ClientConfig --signature-algorithms=[SIGNATURE-RSA-PKCS1-SHA256]
  expect-throws-prefix "INVALID_ARGUMENT":
    ClientConfig --alpn-protocols=[""]
  long-alpn := (ByteArray 256: 'a').to-string
  expect-throws-prefix "INVALID_ARGUMENT":
    ClientConfig --alpn-protocols=[long-alpn]
  expect-throws-prefix "INVALID_ARGUMENT":
    ClientConfig --cipher-suites=["not-a-suite"]

  // 5) Server rejects unsolicited cookie extension in ClientHello with ALERT-ILLEGAL-PARAMETER.
  cookie-pair := TestSocket.pair
  s-cookie := wrap-server-socket_ (cookie-pair[1] as TestSocket) srv-cfg
  s-cookie-latch := monitor.Latch
  task:: s-cookie-latch.set (catch: s-cookie.handshake)

  eph := generate-ecdh-key-pair GROUP-SECP384R1
  ch-cookie := build-client-hello
      --random=(crypto.random --size=32)
      --legacy-session-id=(crypto.random --size=32)
      --cipher-suites=[TLS-AES-256-GCM-SHA384]
      --server-name="a.test"
      --alpn-protocols=["http/1.1"]
      --supported-groups=[GROUP-SECP384R1]
      --offered-group=GROUP-SECP384R1
      --key-share=(encode-ecdh-key-share GROUP-SECP384R1 eph)
      --signature-algorithms=SUPPORTED-SIGNATURE-SCHEMES
      --record-size-limit=2048
      --cookie=#[0x01, 0x02, 0x03]
  rw := RecordWriter (cookie-pair[0] as TestSocket).out TLS-AES-256-GCM-SHA384
  rw.write-plaintext-handshake ch-cookie.bytes
  s-err := s-cookie-latch.get
  expect s-err is TlsAlertException
  expect-equals ALERT-ILLEGAL-PARAMETER (s-err as TlsAlertException).description
  (cookie-pair[0] as TestSocket).close

// ---------------------------------------------------------------------------
// R1: blocked write does not hang close() or fatal alert.

test-r1-blocked-write-close-and-fatal-alert -> none:
  bundle := make-server-cert-and-anchor
  chain := bundle[0] as CertificateChain
  anchor := bundle[1] as TrustAnchor
  srv-cfg := ServerConfig --certificate=chain --enable-resumption=false
  cli-cfg := ClientConfig --trust-roots=[anchor] --preferred-groups=[GROUP-SECP384R1]

  // Part A: close() with a writer stalled inside raw-socket write returns
  // within ALERT-WRITE-TIMEOUT (~2s) instead of hanging forever.
  conns := connected-tls-pair --server-config=srv-cfg --client-config=cli-cfg
  c-tls := conns[0] as Socket
  s-tls := conns[1] as Socket
  s-raw := conns[3] as TestSocket

  stall := s-raw.stall-next-write --n=1
  writer-done := monitor.Latch
  task:: writer-done.set (catch: s-tls.out.write "stalled-write")
  sleep --ms=30  // Ensure writer holds write-mutex_ and is blocked in s-raw.

  t0 := Time.monotonic-us
  s-tls.close
  elapsed-ms := (Time.monotonic-us - t0) / 1000
  // Bounded by ALERT-WRITE-TIMEOUT (2000ms); allow generous scheduling margin.
  expect elapsed-ms >= 1500
  expect elapsed-ms < 4500
  stall.set true
  writer-done.get
  c-tls.close

  // Part B: reader triggering fatal alert while writer holds write-mutex_
  // skips waiting on write-mutex_ and fails immediately.
  conns2 := connected-tls-pair --server-config=srv-cfg --client-config=cli-cfg
  c-tls2 := conns2[0] as Socket
  s-tls2 := conns2[1] as Socket
  c-raw2 := conns2[2] as TestSocket
  s-raw2 := conns2[3] as TestSocket

  stall2 := s-raw2.stall-next-write --n=1
  writer-done2 := monitor.Latch
  task:: writer-done2.set (catch: s-tls2.out.write "stalled-write-2")
  sleep --ms=30

  // Inject a malformed encrypted record (invalid AEAD tag) directly into c-raw2.out.
  bad-rec := ByteArray (5 + 24)
  bad-rec[0] = RECORD-TYPE-APPLICATION-DATA
  BIG-ENDIAN.put-uint16 bad-rec 1 LEGACY-VERSION-TLS12
  BIG-ENDIAN.put-uint16 bad-rec 3 24
  c-raw2.out.write bad-rec

  t1 := Time.monotonic-us
  read-err := catch: s-tls2.in.read
  alert-ms := (Time.monotonic-us - t1) / 1000
  expect read-err is TlsAlertException
  expect-equals ALERT-BAD-RECORD-MAC (read-err as TlsAlertException).description
  expect alert-ms < 500

  stall2.set true
  writer-done2.get
  c-tls2.close
  s-tls2.close

// ---------------------------------------------------------------------------
// R1: KeyUpdate(update_requested=1) does not block reader while write mutex is held,
// and replies before the next application data write.

test-r1-deferred-key-update -> none:
  bundle := make-server-cert-and-anchor
  chain := bundle[0] as CertificateChain
  suite := TLS-AES-256-GCM-SHA384
  srv-cfg := ServerConfig --certificate=chain --enable-resumption=false

  // Perform a manual client handshake so we have direct control over client
  // RecordWriter/RecordReader and can send KeyUpdate(request_update=1) and
  // inspect the exact wire records coming back from the server.
  pair := TestSocket.pair
  c-raw := pair[0] as TestSocket
  s-raw := pair[1] as TestSocket
  s-tls := wrap-server-socket_ s-raw srv-cfg
  s-done := monitor.Latch
  task:: s-done.set (catch: s-tls.handshake)

  ks := KeySchedule suite
  c-rr := RecordReader c-raw.in suite
  c-rw := RecordWriter c-raw.out suite
  eph := generate-ecdh-key-pair GROUP-SECP384R1
  ch := build-client-hello
      --random=(crypto.random --size=32)
      --legacy-session-id=(crypto.random --size=32)
      --cipher-suites=[suite]
      --server-name="test.local"
      --alpn-protocols=[]
      --supported-groups=[GROUP-SECP384R1]
      --offered-group=GROUP-SECP384R1
      --key-share=(encode-ecdh-key-share GROUP-SECP384R1 eph)
      --signature-algorithms=SUPPORTED-SIGNATURE-SCHEMES
      --record-size-limit=2048
  ks.add-transcript ch.bytes
  c-rw.write-plaintext-handshake ch.bytes
  c-rr.allow-ccs = true

  hs-r1 := HandshakeReader (:: c-rr.read-plaintext-handshake-chunk)
      --transcript-sink=(:: | b f t | ks.add-transcript b f t)
  sh := parse-server-hello hs-r1
  shared := compute-ecdh-shared-secret GROUP-SECP384R1 eph.private-key sh.key-share
  early := ks.derive-early-secret
  hs-secrets := ks.derive-handshake-secrets --early-secret=early --shared-secret=shared --server-hello-transcript-hash=ks.transcript-hash
  c-rr.set-read-keys (TrafficKeys.from-secret suite hs-secrets.server-traffic-secret)
  c-rw.set-write-keys (TrafficKeys.from-secret suite hs-secrets.client-traffic-secret)

  read-enc-hs := ::
    rec := c-rr.read-encrypted
    expect rec != null
    expect-equals RECORD-TYPE-HANDSHAKE rec.content-type
    rec.read-all
  hs-r2 := HandshakeReader read-enc-hs --transcript-sink=(:: | b f t | ks.add-transcript b f t)
  parse-encrypted-extensions hs-r2 --offered-alpn=[] --offered-sni=true --offered-record-size-limit=true
  cert-hdr := parse-handshake-header hs-r2 --expected-type=HS-CERTIFICATE
  parse-certificate-message-body hs-r2 cert-hdr.end-offset
  cv-hdr := parse-handshake-header hs-r2 --expected-type=HS-CERTIFICATE-VERIFY
  hs-r2.read-bytes cv-hdr.body-len
  hs-r2.sync-transcript
  fin-hdr := parse-handshake-header hs-r2 --expected-type=HS-FINISHED
  hs-r2.read-bytes fin-hdr.body-len
  hs-r2.sync-transcript

  app-secrets := ks.derive-application-secrets --handshake-secret=hs-secrets.handshake-secret --server-finished-transcript-hash=ks.transcript-hash
  c-fin := build-finished (ks.compute-finished-verify-data --base-key=hs-secrets.client-traffic-secret --transcript-hash=ks.transcript-hash)
  c-rw.write-encrypted c-fin --content-type=RECORD-TYPE-HANDSHAKE

  c-write-secret := app-secrets.client-traffic-secret
  s-write-secret := app-secrets.server-traffic-secret
  c-rr.set-read-keys (TrafficKeys.from-secret suite s-write-secret)
  c-rw.set-write-keys (TrafficKeys.from-secret suite c-write-secret)
  expect s-done.get == null

  // Now stall the server's next raw write so a server writer holds write-mutex_.
  stall := s-raw.stall-next-write --n=1
  w1-done := monitor.Latch
  task:: w1-done.set (catch: s-tls.out.write "first")
  sleep --ms=30

  // Client sends KeyUpdate(request_update=1), rotates its write keys, and sends "after-ku".
  c-rw.write-encrypted (build-key-update --request-update=true) --content-type=RECORD-TYPE-HANDSHAKE
  c-write-secret = ks.derive-next-application-secret c-write-secret
  c-rw.set-write-keys (TrafficKeys.from-secret suite c-write-secret)
  c-rw.write-encrypted "after-ku" --content-type=RECORD-TYPE-APPLICATION-DATA

  // Server reader MUST process KeyUpdate and deliver "after-ku" WITHOUT waiting for write-mutex_!
  t0 := Time.monotonic-us
  got := s-tls.in.read
  read-ms := (Time.monotonic-us - t0) / 1000
  expect-equals "after-ku" got.to-string
  expect read-ms < 500

  // Unblock the stalled "first" write, then perform a second server write "second".
  stall.set true
  expect w1-done.get == null
  s-tls.out.write "second"

  // Client reads:
  // 1) "first" under OLD server write key
  rec1 := c-rr.read-encrypted
  expect-equals RECORD-TYPE-APPLICATION-DATA rec1.content-type
  expect-equals "first" rec1.read-all.to-string

  // 2) Server's deferred KeyUpdate(update_not_requested=0) under OLD server write key
  rec2 := c-rr.read-encrypted
  expect-equals RECORD-TYPE-HANDSHAKE rec2.content-type
  expect-equals #[HS-KEY-UPDATE, 0, 0, 1, 0] rec2.read-all

  // Rotate client's read keys and verify "second" decrypts under NEW server write key!
  s-write-secret = ks.derive-next-application-secret s-write-secret
  c-rr.set-read-keys (TrafficKeys.from-secret suite s-write-secret)
  rec3 := c-rr.read-encrypted
  expect-equals RECORD-TYPE-APPLICATION-DATA rec3.content-type
  expect-equals "second" rec3.read-all.to-string

  s-tls.close
  c-raw.close

// ---------------------------------------------------------------------------
// M1: RFC 6066 max_fragment_length offered, accepted, enforced; RSL wins if both echoed.

class MockEstablished_:
  c-tls/Socket
  c-raw/TestSocket
  s-rr/RecordReader
  s-rw/RecordWriter
  ch/RawClientHelloInfo_

  constructor .c-tls .c-raw .s-rr .s-rw .ch:

/**
Runs a mock server handshake that accepts a client's CH1 and sends customizable
  EncryptedExtensions, then invokes $on-established (when non-null) with a
  $MockEstablished_ handle.
*/
run-mock-server-handshake_
    --client-config/ClientConfig
    --leaf-key/EcKeyPair
    --leaf-der/ByteArray
    --ee-extensions/List
    --corrupt-finished/bool=false
    --send-cert-request-no-sig/bool=false
    --server-name/string="test.local"
    --on-established/Lambda?=null -> none:
  pair := TestSocket.pair
  c-raw := pair[0] as TestSocket
  s-raw := pair[1] as TestSocket
  c-tls := Socket.client c-raw --config=client-config --server-name=server-name

  suite := client-config.cipher-suites.first as CipherSuite
  group := client-config.preferred-groups.first as int
  c-done := monitor.Latch
  task:: c-done.set (catch: c-tls.handshake)

  ch-bytes := read-client-hello-raw_ s-raw
  ch := parse-raw-client-hello_ ch-bytes

  ks := KeySchedule suite
  ks.add-transcript ch-bytes
  s-eph := generate-ecdh-key-pair group
  s-point := encode-ecdh-key-share group s-eph
  sh-bytes := build-raw-server-hello_
      --random=(crypto.random --size=32)
      --session-id=ch.session-id
      --suite-id=suite.id
      --extensions=[ext-supported-versions-13_, ext-key-share-server_ group s-point]
  ks.add-transcript sh-bytes

  s-rw := RecordWriter s-raw.out suite --max-plaintext-size=MAX-PLAINTEXT-SIZE
  s-rr := RecordReader s-raw.in suite
  s-rr.allow-ccs = true
  s-rw.write-plaintext-handshake sh-bytes

  client-point := ch.key-shares[group] as ByteArray
  shared := compute-ecdh-shared-secret group s-eph.private-key client-point
  hs-secrets := ks.derive-handshake-secrets
      --early-secret=ks.derive-early-secret
      --shared-secret=shared
      --server-hello-transcript-hash=ks.transcript-hash
  s-rw.set-write-keys (TrafficKeys.from-secret suite hs-secrets.server-traffic-secret)
  s-rr.set-read-keys (TrafficKeys.from-secret suite hs-secrets.client-traffic-secret)

  ee-bytes := build-raw-encrypted-extensions_ ee-extensions
  ks.add-transcript ee-bytes
  catch: s-rw.write-encrypted ee-bytes --content-type=RECORD-TYPE-HANDSHAKE

  if send-cert-request-no-sig:
    cr-bytes := build-raw-certificate-request_ --context=#[1, 2] --extensions=[]
    ks.add-transcript cr-bytes
    catch: s-rw.write-encrypted cr-bytes --content-type=RECORD-TYPE-HANDSHAKE

  cert-bytes := build-raw-certificate_ [leaf-der]
  ks.add-transcript cert-bytes
  catch: s-rw.write-encrypted cert-bytes --content-type=RECORD-TYPE-HANDSHAKE

  chain := CertificateChain --certificates=[leaf-der] --private-key=leaf-key.private-key
  cv-sig := chain.sign-certificate-verify ks.transcript-hash --is-server=true
  cv-bytes := build-certificate-verify --signature-scheme=chain.signature-scheme --signature=cv-sig
  ks.add-transcript cv-bytes
  catch: s-rw.write-encrypted cv-bytes --content-type=RECORD-TYPE-HANDSHAKE

  verify-data := ks.compute-finished-verify-data --base-key=hs-secrets.server-traffic-secret --transcript-hash=ks.transcript-hash
  if corrupt-finished:
    verify-data = verify-data.copy
    verify-data[0] ^= 0xff
  fin-bytes := build-finished verify-data
  ks.add-transcript fin-bytes
  catch: s-rw.write-encrypted fin-bytes --content-type=RECORD-TYPE-HANDSHAKE

  app-secrets := ks.derive-application-secrets
      --handshake-secret=hs-secrets.handshake-secret
      --server-finished-transcript-hash=ks.transcript-hash

  // Wait for client failure on negative cases.
  if corrupt-finished or send-cert-request-no-sig or on-established == null:
    err := c-done.get
    s-raw.close
    c-raw.close
    if err: throw err
    return

  // Read client Finished if handshake succeeds.
  c-fin-err := catch:
    rec := s-rr.read-encrypted
    expect rec != null
    expect-equals RECORD-TYPE-HANDSHAKE rec.content-type
  s-rr.allow-ccs = false
  s-rw.set-write-keys (TrafficKeys.from-secret suite app-secrets.server-traffic-secret)
  s-rr.set-read-keys (TrafficKeys.from-secret suite app-secrets.client-traffic-secret)

  c-err := c-done.get
  if c-err:
    s-raw.close
    c-raw.close
    throw c-err
  expect c-fin-err == null
  try:
    on-established.call (MockEstablished_ c-tls c-raw s-rr s-rw ch)
  finally:
    c-tls.close
    s-raw.close

test-m1-max-fragment-length -> none:
  bundle := make-server-cert-and-anchor
  anchor := bundle[1] as TrustAnchor
  leaf-key := bundle[2] as EcKeyPair
  leaf-der := bundle[3] as ByteArray

  // 1) ClientConfig.max-fragment-length-code mapping.
  expect-equals 1 (ClientConfig --record-size-limit=512).max-fragment-length-code
  expect-equals 2 (ClientConfig --record-size-limit=1024).max-fragment-length-code
  expect-equals 2 (ClientConfig --record-size-limit=1500).max-fragment-length-code
  expect-equals 3 (ClientConfig --record-size-limit=2048).max-fragment-length-code
  expect-equals 4 (ClientConfig --record-size-limit=4096).max-fragment-length-code
  expect (ClientConfig --record-size-limit=8192).max-fragment-length-code == null
  expect (ClientConfig --record-size-limit=256).max-fragment-length-code == null
  expect (ClientConfig --record-size-limit=0).record-size-limit == null
  expect (ClientConfig --record-size-limit=0).max-fragment-length-code == null
  expect (ClientConfig --record-size-limit=2048 --offer-max-fragment-length=false).max-fragment-length-code == null

  // 2) Server ignores record_size_limit and echoes max_fragment_length=2 (1024 bytes).
  cli-cfg := ClientConfig
      --trust-roots=[anchor]
      --preferred-groups=[GROUP-SECP384R1]
      --cipher-suites=[TLS-AES-128-GCM-SHA256]
      --record-size-limit=1024
  run-mock-server-handshake_
      --client-config=cli-cfg
      --leaf-key=leaf-key
      --leaf-der=leaf-der
      --ee-extensions=[ext-mfl_ 2]
      --on-established=(:: | m/MockEstablished_ |
        c-tls := m.c-tls
        c-raw := m.c-raw
        s-rr := m.s-rr
        s-rw := m.s-rw
        ch := m.ch
        // Client offered max_fragment_length=2 in CH1.
        expect (ch.extensions.contains EXT-MAX-FRAGMENT-LENGTH)
        expect-equals #[2] ch.extensions[EXT-MAX-FRAGMENT-LENGTH]

        // Client write of 2500 bytes is fragmented to <= 1024 bytes plaintext per record.
        c-raw.record-writes = true
        c-tls.out.write (ByteArray 2500: it & 0xff)
        expect c-raw.recorded-writes.size >= 3
        c-raw.recorded-writes.do: | wire |
          w := wire as ByteArray
          wire-len := BIG-ENDIAN.uint16 w 3
          expect wire-len <= 1024 + 1 + 16
        // Drain the 3 records on server side.
        total-rx := 0
        while total-rx < 2500:
          r := s-rr.read-encrypted
          total-rx += r.read-all.size
        expect-equals 2500 total-rx

        // Server sends exactly 1024 bytes -> accepted.
        s-rw.write-encrypted (ByteArray 1024: 0x41) --content-type=RECORD-TYPE-APPLICATION-DATA
        got := io.Buffer
        while got.size < 1024:
          got.write c-tls.in.read
        expect-equals 1024 got.size

        // Server sends 1025 bytes -> rejected with ALERT-RECORD-OVERFLOW.
        s-rw.write-encrypted (ByteArray 1025: 0x42) --content-type=RECORD-TYPE-APPLICATION-DATA
        expect-alert ALERT-RECORD-OVERFLOW:
          c-tls.in.read
      )

  // 3) Server echoes DIFFERENT max_fragment_length code -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-mock-server-handshake_
        --client-config=cli-cfg
        --leaf-key=leaf-key
        --leaf-der=leaf-der
        --ee-extensions=[ext-mfl_ 1]

  // 4) Server echoes unsolicited max_fragment_length -> ALERT-UNSUPPORTED-EXTENSION.
  cli-no-mfl := ClientConfig
      --trust-roots=[anchor]
      --preferred-groups=[GROUP-SECP384R1]
      --cipher-suites=[TLS-AES-128-GCM-SHA256]
      --record-size-limit=1024
      --offer-max-fragment-length=false
  expect-alert ALERT-UNSUPPORTED-EXTENSION:
    run-mock-server-handshake_
        --client-config=cli-no-mfl
        --leaf-key=leaf-key
        --leaf-der=leaf-der
        --ee-extensions=[ext-mfl_ 2]

  // 5) Both record_size_limit (512) and max_fragment_length (3 = 2048) echoed -> RSL wins.
  cli-both := ClientConfig
      --trust-roots=[anchor]
      --preferred-groups=[GROUP-SECP384R1]
      --cipher-suites=[TLS-AES-128-GCM-SHA256]
      --record-size-limit=2048
  run-mock-server-handshake_
      --client-config=cli-both
      --leaf-key=leaf-key
      --leaf-der=leaf-der
      --ee-extensions=[ext-rsl_ 512, ext-mfl_ 3]
      --on-established=(:: | m/MockEstablished_ |
        c-tls := m.c-tls
        c-raw := m.c-raw
        s-rw := m.s-rw
        // Client writes 1024 bytes -> split into <= 511-byte plaintext chunks (512 - 1 content type).
        c-raw.record-writes = true
        c-tls.out.write (ByteArray 1024: 0x77)
        expect c-raw.recorded-writes.size >= 3
        c-raw.recorded-writes.do: | wire |
          wire-len := BIG-ENDIAN.uint16 (wire as ByteArray) 3
          expect wire-len <= 512 + 16
        // Server sends 2048-byte inner plaintext (2047 payload + 1 type) -> accepted under RSL=2048.
        s-rw.write-encrypted (ByteArray 2047: 0x55) --content-type=RECORD-TYPE-APPLICATION-DATA
        got := io.Buffer
        while got.size < 2047:
          got.write c-tls.in.read
        expect-equals 2047 got.size
        // Server sends 2048-byte payload (2049 inner > RSL=2048) -> rejected with ALERT-RECORD-OVERFLOW.
        s-rw.write-encrypted (ByteArray 2048: 0x56) --content-type=RECORD-TYPE-APPLICATION-DATA
        expect-alert ALERT-RECORD-OVERFLOW:
          c-tls.in.read
      )

// ---------------------------------------------------------------------------
// Flush: socket.out.flush drains corked bytes when no-delay = false.

test-cork-out-flush -> none:
  bundle := make-server-cert-and-anchor
  chain := bundle[0] as CertificateChain
  anchor := bundle[1] as TrustAnchor
  srv-cfg := ServerConfig --certificate=chain --enable-resumption=false
  cli-cfg := ClientConfig --trust-roots=[anchor] --preferred-groups=[GROUP-SECP384R1]

  conns := connected-tls-pair --server-config=srv-cfg --client-config=cli-cfg
  c-tls := conns[0] as Socket
  s-tls := conns[1] as Socket
  c-raw := conns[2] as TestSocket

  c-tls.no-delay = false
  c-raw.record-writes = true
  c-tls.out.write "part-1-"
  c-tls.out.write "part-2"
  // Still corked; nothing emitted on the wire yet.
  expect-equals 0 c-raw.recorded-writes.size

  c-tls.out.flush
  expect-equals 1 c-raw.recorded-writes.size
  expect-equals "part-1-part-2" s-tls.in.read.to-string

  // Flushing again when empty sends nothing.
  c-tls.out.flush
  expect-equals 1 c-raw.recorded-writes.size

  c-tls.close
  s-tls.close

// ---------------------------------------------------------------------------
// Client-side negative handshake cases (including T3).

/** Helper to run a client against a raw server lambda that receives `(s-raw, ch1)`. */
run-client-against-raw-server_
    --client-config/ClientConfig
    --server-name/string="test.local"
    server-fn/Lambda -> none:
  pair := TestSocket.pair
  c-raw := pair[0] as TestSocket
  s-raw := pair[1] as TestSocket
  c-tls := Socket.client c-raw --config=client-config --server-name=server-name

  s-done := monitor.Latch
  task::
    err := catch:
      ch1-bytes := read-client-hello-raw_ s-raw
      ch1 := parse-raw-client-hello_ ch1-bytes
      server-fn.call s-raw ch1
    s-done.set err

  try:
    c-tls.handshake
  finally:
    c-tls.close
    s-raw.close
    s-done.get

test-client-negative-handshakes -> none:
  bundle := make-server-cert-and-anchor
  anchor := bundle[1] as TrustAnchor
  leaf-key := bundle[2] as EcKeyPair
  leaf-der := bundle[3] as ByteArray

  base-cfg := ClientConfig
      --trust-roots=[anchor]
      --preferred-groups=[GROUP-SECP256R1, GROUP-SECP384R1]
      --cipher-suites=[TLS-AES-128-GCM-SHA256]

  // 1) TLS 1.2 downgrade sentinel in ServerHello.random -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      rand := ByteArray 32
      rand.replace 24 #[0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]
      s-eph := generate-ecdh-key-pair GROUP-SECP256R1
      sh := build-raw-server-hello_
          --random=rand
          --session-id=ch1.session-id
          --suite-id=TLS-AES-128-GCM-SHA256.id
          --extensions=[ext-supported-versions-13_, ext-key-share-server_ GROUP-SECP256R1 (encode-ecdh-key-share GROUP-SECP256R1 s-eph)]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 2) TLS 1.1 downgrade sentinel in ServerHello.random -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      rand := ByteArray 32
      rand.replace 24 #[0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00]
      s-eph := generate-ecdh-key-pair GROUP-SECP256R1
      sh := build-raw-server-hello_
          --random=rand
          --session-id=ch1.session-id
          --suite-id=TLS-AES-128-GCM-SHA256.id
          --extensions=[ext-supported-versions-13_, ext-key-share-server_ GROUP-SECP256R1 (encode-ecdh-key-share GROUP-SECP256R1 s-eph)]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 3) T3: HRR naming already-offered group WITH a cookie -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      hrr := build-raw-server-hello_
          --random=HRR-RANDOM
          --session-id=ch1.session-id
          --suite-id=TLS-AES-128-GCM-SHA256.id
          --extensions=[ext-supported-versions-13_, ext-key-share-hrr_ GROUP-SECP256R1, ext-cookie_ #[1, 2, 3, 4]]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake hrr
    )

  // 4) Second HRR -> ALERT-UNEXPECTED-MESSAGE.
  expect-alert ALERT-UNEXPECTED-MESSAGE:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      rw := RecordWriter s-raw.out TLS-AES-128-GCM-SHA256
      hrr1 := build-raw-server-hello_
          --random=HRR-RANDOM
          --session-id=ch1.session-id
          --suite-id=TLS-AES-128-GCM-SHA256.id
          --extensions=[ext-supported-versions-13_, ext-key-share-hrr_ GROUP-SECP384R1]
      rw.write-plaintext-handshake hrr1
      // Read CH2 (skipping optional CCS).
      rr := RecordReader s-raw.in TLS-AES-128-GCM-SHA256
      rr.allow-ccs = true
      ch2 := rr.read-plaintext-handshake-chunk
      expect ch2 != null
      // Send a second HRR.
      rw.write-plaintext-handshake hrr1
    )

  // 5) HRR requesting unsupported group -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      hrr := build-raw-server-hello_
          --random=HRR-RANDOM
          --session-id=ch1.session-id
          --suite-id=TLS-AES-128-GCM-SHA256.id
          --extensions=[ext-supported-versions-13_, ext-key-share-hrr_ GROUP-SECP521R1]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake hrr
    )

  // 6) HRR containing pre_shared_key -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      hrr := build-raw-server-hello_
          --random=HRR-RANDOM
          --session-id=ch1.session-id
          --suite-id=TLS-AES-128-GCM-SHA256.id
          --extensions=[
            ext-supported-versions-13_,
            ext-key-share-hrr_ GROUP-SECP384R1,
            encode-ext_ EXT-PRE-SHARED-KEY #[0x00, 0x00],
          ]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake hrr
    )

  // 7) ServerHello legacy_session_id mismatch -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      bad-sid := ch1.session-id.copy
      bad-sid[0] ^= 0xff
      s-eph := generate-ecdh-key-pair GROUP-SECP256R1
      sh := build-raw-server-hello_
          --random=(crypto.random --size=32)
          --session-id=bad-sid
          --suite-id=TLS-AES-128-GCM-SHA256.id
          --extensions=[ext-supported-versions-13_, ext-key-share-server_ GROUP-SECP256R1 (encode-ecdh-key-share GROUP-SECP256R1 s-eph)]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 8) ServerHello unoffered cipher suite -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      s-eph := generate-ecdh-key-pair GROUP-SECP256R1
      sh := build-raw-server-hello_
          --random=(crypto.random --size=32)
          --session-id=ch1.session-id
          --suite-id=TLS-AES-256-GCM-SHA384.id  // client only offered AES-128-GCM
          --extensions=[ext-supported-versions-13_, ext-key-share-server_ GROUP-SECP256R1 (encode-ecdh-key-share GROUP-SECP256R1 s-eph)]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 9) ServerHello missing supported_versions -> ALERT-PROTOCOL-VERSION
  //    when TLS 1.2 is disabled.
  tls13-only-cfg := ClientConfig
      --trust-roots=[anchor]
      --preferred-groups=[GROUP-SECP256R1, GROUP-SECP384R1]
      --cipher-suites=[TLS-AES-128-GCM-SHA256]
      --no-tls12
  expect-alert ALERT-PROTOCOL-VERSION:
    run-client-against-raw-server_ --client-config=tls13-only-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      s-eph := generate-ecdh-key-pair GROUP-SECP256R1
      sh := build-raw-server-hello_
          --random=(crypto.random --size=32)
          --session-id=ch1.session-id
          --suite-id=TLS-AES-128-GCM-SHA256.id
          --extensions=[ext-key-share-server_ GROUP-SECP256R1 (encode-ecdh-key-share GROUP-SECP256R1 s-eph)]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 9b) With the TLS 1.2 fallback, such a ServerHello is a TLS 1.2 ServerHello,
  //     which must not contain a key_share -> ALERT-UNSUPPORTED-EXTENSION.
  expect-alert ALERT-UNSUPPORTED-EXTENSION:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      s-eph := generate-ecdh-key-pair GROUP-SECP256R1
      sh := build-raw-server-hello_
          --random=(crypto.random --size=32)
          --session-id=ch1.session-id
          --suite-id=0xc02f
          --extensions=[ext-key-share-server_ GROUP-SECP256R1 (encode-ecdh-key-share GROUP-SECP256R1 s-eph)]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 10) Extra handshake bytes after ServerHello (key-change boundary) -> ALERT-UNEXPECTED-MESSAGE.
  expect-alert ALERT-UNEXPECTED-MESSAGE:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      s-eph := generate-ecdh-key-pair GROUP-SECP256R1
      sh := build-raw-server-hello_
          --random=(crypto.random --size=32)
          --session-id=ch1.session-id
          --suite-id=TLS-AES-128-GCM-SHA256.id
          --extensions=[ext-supported-versions-13_, ext-key-share-server_ GROUP-SECP256R1 (encode-ecdh-key-share GROUP-SECP256R1 s-eph)]
      // Append trailing handshake bytes into the SAME plaintext handshake record.
      combined := ByteArray (sh.size + 4)
      combined.replace 0 sh
      combined[sh.size] = HS-ENCRYPTED-EXTENSIONS
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake combined
    )

  // 11) Server Finished verify_data mismatch -> ALERT-DECRYPT-ERROR.
  p384-cfg := ClientConfig
      --trust-roots=[anchor]
      --preferred-groups=[GROUP-SECP384R1]
      --cipher-suites=[TLS-AES-128-GCM-SHA256]
  expect-alert ALERT-DECRYPT-ERROR:
    run-mock-server-handshake_
        --client-config=p384-cfg
        --leaf-key=leaf-key
        --leaf-der=leaf-der
        --ee-extensions=[]
        --corrupt-finished=true

  // 12) Unsolicited EncryptedExtensions: ALPN when client offered none -> ALERT-UNSUPPORTED-EXTENSION.
  expect-alert ALERT-UNSUPPORTED-EXTENSION:
    run-mock-server-handshake_
        --client-config=p384-cfg
        --leaf-key=leaf-key
        --leaf-der=leaf-der
        --ee-extensions=[ext-alpn_ "http/1.1"]

  // 13) Unsolicited EncryptedExtensions: record_size_limit when disabled (0) -> ALERT-UNSUPPORTED-EXTENSION.
  no-rsl-cfg := ClientConfig
      --trust-roots=[anchor]
      --preferred-groups=[GROUP-SECP384R1]
      --cipher-suites=[TLS-AES-128-GCM-SHA256]
      --record-size-limit=0
  expect-alert ALERT-UNSUPPORTED-EXTENSION:
    run-mock-server-handshake_
        --client-config=no-rsl-cfg
        --leaf-key=leaf-key
        --leaf-der=leaf-der
        --ee-extensions=[ext-rsl_ 2048]

  // 14) Server CertificateRequest missing signature_algorithms in real client handshake -> ALERT-MISSING-EXTENSION.
  expect-alert ALERT-MISSING-EXTENSION:
    run-mock-server-handshake_
        --client-config=p384-cfg
        --leaf-key=leaf-key
        --leaf-der=leaf-der
        --ee-extensions=[]
        --send-cert-request-no-sig=true

  // TLS 1.2 fallback.
  tls12-sh := :: | ch1/RawClientHelloInfo_ suite-id/int extensions/List |
    random := crypto.random --size=32
    build-raw-server-hello_ --random=random --session-id=#[] --suite-id=suite-id --extensions=extensions

  // 15) TLS 1.2 ServerHello with the downgrade sentinel -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      random := crypto.random --size=32
      random.replace 24 #[0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]
      sh := build-raw-server-hello_ --random=random --session-id=#[] --suite-id=0xc02f --extensions=[]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 16) TLS 1.2 ServerHello echoing the random session ID (resumption) -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      sh := build-raw-server-hello_
          --random=(crypto.random --size=32)
          --session-id=ch1.session-id
          --suite-id=0xc02f
          --extensions=[]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 17) TLS 1.2 ServerHello selecting an unoffered (CBC) suite -> ALERT-ILLEGAL-PARAMETER.
  expect-alert ALERT-ILLEGAL-PARAMETER:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      sh := tls12-sh.call ch1 0xc013 []
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 18) supported_versions selecting TLS 1.2 -> ALERT-PROTOCOL-VERSION (RFC 8446 Section 4.2.1).
  expect-alert ALERT-PROTOCOL-VERSION:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      sh := tls12-sh.call ch1 0xc02f [encode-ext_ EXT-SUPPORTED-VERSIONS #[0x03, 0x03]]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 19) ChangeCipherSpec in the server's TLS 1.2 flight -> ALERT-UNEXPECTED-MESSAGE.
  expect-alert ALERT-UNEXPECTED-MESSAGE:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      sh := tls12-sh.call ch1 0xc02f []
      writer := RecordWriter s-raw.out TLS-AES-128-GCM-SHA256
      writer.write-plaintext-handshake sh
      writer.write-change-cipher-spec
    )

  // 20) Non-empty renegotiation_info -> ALERT-HANDSHAKE-FAILURE.
  expect-alert ALERT-HANDSHAKE-FAILURE:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      sh := tls12-sh.call ch1 0xc02f [encode-ext_ EXT-RENEGOTIATION-INFO #[1, 0]]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 21) TLS 1.2-only extension in a TLS 1.3 ServerHello -> ALERT-UNSUPPORTED-EXTENSION.
  expect-alert ALERT-UNSUPPORTED-EXTENSION:
    run-client-against-raw-server_ --client-config=base-cfg (:: | s-raw/TestSocket ch1/RawClientHelloInfo_ |
      s-eph := generate-ecdh-key-pair GROUP-SECP256R1
      sh := build-raw-server-hello_
          --random=(crypto.random --size=32)
          --session-id=ch1.session-id
          --suite-id=TLS-AES-128-GCM-SHA256.id
          --extensions=[
            ext-supported-versions-13_,
            ext-key-share-server_ GROUP-SECP256R1 (encode-ecdh-key-share GROUP-SECP256R1 s-eph),
            encode-ext_ EXT-EXTENDED-MASTER-SECRET #[],
          ]
      (RecordWriter s-raw.out TLS-AES-128-GCM-SHA256).write-plaintext-handshake sh
    )

  // 22) The ClientHello offers TLS 1.2 unless disabled.
  [base-cfg, tls13-only-cfg].do: | cfg/ClientConfig |
    pair := TestSocket.pair
    c-raw := pair[0] as TestSocket
    s-raw := pair[1] as TestSocket
    c-tls := Socket.client c-raw --config=cfg --server-name="test.local"
    done := monitor.Latch
    task:: done.set (catch: c-tls.handshake)
    ch := parse-raw-client-hello_ (read-client-hello-raw_ s-raw)
    versions := ch.extensions[EXT-SUPPORTED-VERSIONS] as ByteArray
    if cfg.tls12:
      expect-equals #[4, 0x03, 0x04, 0x03, 0x03] versions
      expect (ch.extensions.contains EXT-EXTENDED-MASTER-SECRET)
      expect (ch.extensions.contains EXT-RENEGOTIATION-INFO)
      expect (ch.extensions.contains EXT-EC-POINT-FORMATS)
    else:
      expect-equals #[2, 0x03, 0x04] versions
      expect-not (ch.extensions.contains EXT-EXTENDED-MASTER-SECRET)
    s-raw.close
    done.get
    c-tls.close

// ---------------------------------------------------------------------------
// Audit round 2 regressions (SEC-1..6, MEM-1..4, TOIT-1..6, FUNC-1..5).

test-audit-round2-fixes -> none:
  test-round2-crypto-and-key-lifecycle_
  test-round2-record-and-handshake-hardening_
  test-round2-memory-and-trust-roots_
  test-round2-socket-and-config_

der-wrap-tlv_ tag/int content/ByteArray -> ByteArray:
  len-bytes/ByteArray := ?
  if content.size < 0x80:
    len-bytes = #[content.size]
  else if content.size < 0x100:
    len-bytes = #[0x81, content.size]
  else:
    len-bytes = #[0x82, (content.size >> 8) & 0xff, content.size & 0xff]
  out := ByteArray (1 + len-bytes.size + content.size)
  out[0] = tag
  out.replace 1 len-bytes
  out.replace (1 + len-bytes.size) content
  return out

der-int_ magnitude/ByteArray -> ByteArray:
  // Strip redundant leading zeros, then prepend 0x00 if high bit set.
  start := 0
  while start < magnitude.size - 1 and magnitude[start] == 0: start++
  body := magnitude[start..]
  if (body[0] & 0x80) != 0:
    body = #[0x00] + body
  return der-wrap-tlv_ 0x02 body

build-pkcs1_ n/ByteArray e/ByteArray p/ByteArray q/ByteArray dp/ByteArray dq/ByteArray qinv/ByteArray trailing/ByteArray -> ByteArray:
  body := (der-int_ #[0]) + (der-int_ n) + (der-int_ e) + (der-int_ #[1]) +
      (der-int_ p) + (der-int_ q) + (der-int_ dp) + (der-int_ dq) + (der-int_ qinv) + trailing
  return der-wrap-tlv_ 0x30 body

test-round2-crypto-and-key-lifecycle_ -> none:
  // SEC-1 & SEC-6: Repeated ClientCertificate RSA-PSS signing exercises blinding
  // seed + (vf_, vi_) squaring cache, and clear zeroes key material.
  rsa-kp := RsaKey.generate --bits=2048
  priv-der := rsa-kp.private-key.der
  pub-der := rsa-kp.public-key.der
  // Build a minimal valid PKCS#1 RSAPrivateKey copy for corruption tests.
  parsed-rsa := RsaPrivateKey.parse priv-der
  expect (parsed-rsa.mod-bits == 2048)

  msg := ByteArray 48: (it * 5 + 3) & 0xff
  3.repeat:
    sig := sign-rsa-pss-with-key parsed-rsa msg --hash-bits=384
    expect (verify-rsa-pss pub-der msg sig --hash-bits=384)
  parsed-rsa.clear
  expect (parsed-rsa.modulus.every: it == 0)
  expect (parsed-rsa.p.every: it == 0)

  // RsaPrivateKey.parse rejects trailing bytes, wrong p*q != n, even modulus, oversized e.
  fresh := RsaPrivateKey.parse priv-der
  bad-q := fresh.q.copy
  bad-q[bad-q.size - 1] ^= 0x02  // keep odd, break p*q == n
  expect-throws-prefix "INVALID_RSA_PRIVATE_KEY":
    RsaPrivateKey.parse (build-pkcs1_ fresh.modulus fresh.exponent fresh.p bad-q fresh.dp fresh.dq fresh.q-inv #[])
  even-n := fresh.modulus.copy
  even-n[even-n.size - 1] &= 0xfe
  expect-throws-prefix "INVALID_RSA_PRIVATE_KEY":
    RsaPrivateKey.parse (build-pkcs1_ even-n fresh.exponent fresh.p fresh.q fresh.dp fresh.dq fresh.q-inv #[])
  expect-throws-prefix "INVALID_RSA_PRIVATE_KEY":
    RsaPrivateKey.parse (build-pkcs1_ fresh.modulus #[0x04, 0x00, 0x01] fresh.p fresh.q fresh.dp fresh.dq fresh.q-inv #[])
  expect-throws-prefix "INVALID_RSA_PRIVATE_KEY":
    RsaPrivateKey.parse (build-pkcs1_ fresh.modulus fresh.exponent fresh.p fresh.q fresh.dp fresh.dq fresh.q-inv (der-int_ #[1]))
  // Corrupted q-inv fails rsa-private-key-matches-spki trial CRT check.
  bad-qinv := fresh.q-inv.copy
  bad-qinv[bad-qinv.size - 1] ^= 0x01
  bad-crt-der := build-pkcs1_ fresh.modulus fresh.exponent fresh.p fresh.q fresh.dp fresh.dq bad-qinv #[]
  expect-not (rsa-private-key-matches-spki bad-crt-der pub-der)
  fresh.clear

  // SEC-6: CertificateChain.clear, ClientCertificate.clear, TicketSealer.close, ServerConfig.close.
  bundle := make-server-cert-and-anchor
  chain := bundle[0] as CertificateChain
  srv-cfg := ServerConfig --certificate=chain
  expect-not (chain.private-key.der.every: it == 0)
  chain.clear
  expect (chain.private-key.der.every: it == 0)
  sealer := TicketSealer
  t-before := sealer.seal --cipher-suite-id=TLS-AES-256-GCM-SHA384.id --resumption-psk=(ByteArray 48: 0x33)
  sealer.close
  expect-null (sealer.open t-before --max-lifetime=(Duration --m=5))
  srv-cfg.close

  c-kp := EcKeyPair.generate --curve=EcKey.CURVE-SECP256R1
  c-cert := make-test-certificate --subject-key=c-kp --dns-names=["client.local"]
  client-cert := ClientCertificate --certificates=[c-cert] --private-key=c-kp.private-key
  client-cert.clear
  expect ((client-cert.private-key as EcKey).der.every: it == 0)

  // SEC-6: Length-prefixed TicketSealer.binding prevents delimiter collisions.
  b1 := TicketSealer.binding --server-name="a\x00\x01b" --alpn=null
  b2 := TicketSealer.binding --server-name="a" --alpn="b"
  expect b1 != b2

  // SEC-6: Empty-hostname ticket is never selected for resumption.
  empty-host-ticket := ClientSessionTicket
      --server-name=""
      --suite=TLS-AES-128-GCM-SHA256
      --ticket=#[1, 2, 3]
      --psk=(ByteArray 32: 0x55)
      --ticket-age-add=0
      --lifetime-s=300
  cfg-empty-ticket := ClientConfig --trust-roots=[] --spki-pins=[ByteArray 32: 1] --no-verify-hostname --session-ticket=empty-host-ticket
  pair-t := TestSocket.pair
  c-t := Socket.client (pair-t[0] as TestSocket) --config=cfg-empty-ticket --server-name=""
  done-t := monitor.Latch
  task:: done-t.set (catch: c-t.handshake)
  ch-t := parse-raw-client-hello_ (read-client-hello-raw_ (pair-t[1] as TestSocket))
  expect-not (ch-t.extensions.contains EXT-PRE-SHARED-KEY)
  (pair-t[1] as TestSocket).close
  done-t.get
  c-t.close

  // TOIT-3 & MEM-4: Non-ASCII UTF-8 in PEM body fails cleanly with INVALID_PEM.
  expect-throws-prefix "INVALID_PEM":
    parse-pem-certificates "-----BEGIN CERTIFICATE-----\nŁAAA\n-----END CERTIFICATE-----\n"

test-round2-record-and-handshake-hardening_ -> none:
  bundle := make-server-cert-and-anchor
  chain := bundle[0] as CertificateChain
  anchor := bundle[1] as TrustAnchor
  leaf-key := bundle[2] as EcKeyPair
  leaf-der := bundle[3] as ByteArray
  srv-cfg := ServerConfig --certificate=chain --enable-resumption=false
  cli-cfg := ClientConfig --trust-roots=[anchor] --preferred-groups=[GROUP-SECP384R1] --cipher-suites=[TLS-AES-128-GCM-SHA256]

  // SEC-2: 0-byte encrypted application_data record rejected during TLS 1.3 handshake.
  expect-alert ALERT-UNEXPECTED-MESSAGE:
    pair := TestSocket.pair
    c-raw := pair[0] as TestSocket
    s-raw := pair[1] as TestSocket
    c-tls := Socket.client c-raw --config=cli-cfg --server-name="test.local"
    done := monitor.Latch
    task::
      e := catch: c-tls.handshake
      done.set e
    suite := TLS-AES-128-GCM-SHA256
    ch := parse-raw-client-hello_ (read-client-hello-raw_ s-raw)
    s-eph := generate-ecdh-key-pair GROUP-SECP384R1
    sh := build-raw-server-hello_
        --random=(crypto.random --size=32)
        --session-id=ch.session-id
        --suite-id=suite.id
        --extensions=[ext-supported-versions-13_, ext-key-share-server_ GROUP-SECP384R1 (encode-ecdh-key-share GROUP-SECP384R1 s-eph)]
    rw := RecordWriter s-raw.out suite
    rw.write-plaintext-handshake sh
    ks := KeySchedule suite
    ks.add-transcript ch.raw-bytes
    ks.add-transcript sh
    shared := compute-ecdh-shared-secret GROUP-SECP384R1 s-eph.private-key (ch.key-shares[GROUP-SECP384R1] as ByteArray)
    hs := ks.derive-handshake-secrets --early-secret=(ks.derive-early-secret) --shared-secret=shared --server-hello-transcript-hash=ks.transcript-hash
    rw.set-write-keys (TrafficKeys.from-secret suite hs.server-traffic-secret)
    ee := build-raw-encrypted-extensions_ []
    rw.write-encrypted ee --content-type=RECORD-TYPE-HANDSHAKE
    // Encrypt a 0-byte inner application_data record (inner plaintext = #[23]).
    inner := #[RECORD-TYPE-APPLICATION-DATA]
    wire-len := inner.size + suite.tag-size
    hdr := #[RECORD-TYPE-APPLICATION-DATA, 3, 3, 0, wire-len]
    // Advance nonce by 1 to match the EE record written above.
    tmp-keys := TrafficKeys.from-secret suite hs.server-traffic-secret
    tmp-keys.next-nonce
    enc := suite.new-encryptor tmp-keys.key tmp-keys.next-nonce
    ct := enc.encrypt inner --authenticated-data=hdr
    s-raw.out.write hdr
    s-raw.out.write ct
    err := done.get
    c-tls.close
    if err: throw err

  // SEC-3: Interleaved ChangeCipherSpec inside fragmented ClientHello rejected.
  pair-ccs := TestSocket.pair
  c-ccs := pair-ccs[0] as TestSocket
  s-ccs := pair-ccs[1] as TestSocket
  s-tls-ccs := wrap-server-socket_ s-ccs srv-cfg
  rw-ccs := RecordWriter c-ccs.out TLS-AES-256-GCM-SHA384
  rw-ccs.write-plaintext-handshake #[HS-CLIENT-HELLO, 0, 0, 40, 0x03, 0x03]
  rw-ccs.write-change-cipher-spec
  rw-ccs.write-plaintext-handshake (ByteArray 38)
  expect-alert ALERT-UNEXPECTED-MESSAGE: s-tls-ccs.in.read
  c-ccs.close

  // SEC-3: Interleaved warning alert inside fragmented ClientHello rejected.
  pair-wa := TestSocket.pair
  c-wa := pair-wa[0] as TestSocket
  s-wa := pair-wa[1] as TestSocket
  s-tls-wa := wrap-server-socket_ s-wa srv-cfg
  rw-wa := RecordWriter c-wa.out TLS-AES-256-GCM-SHA384
  rw-wa.write-plaintext-handshake #[HS-CLIENT-HELLO, 0, 0, 40, 0x03, 0x03]
  rw-wa.write-plaintext-alert ALERT-LEVEL-WARNING ALERT-USER-CANCELED
  rw-wa.write-plaintext-handshake (ByteArray 38)
  expect-alert ALERT-UNEXPECTED-MESSAGE: s-tls-wa.in.read
  c-wa.close

  // SEC-4: Invalid alert level (0xff) with close_notify throws illegal_parameter (not from-peer).
  pair-lvl := TestSocket.pair
  c-lvl := pair-lvl[0] as TestSocket
  s-lvl := pair-lvl[1] as TestSocket
  r-lvl := RecordReader s-lvl.in TLS-AES-256-GCM-SHA384
  c-lvl.out.write #[RECORD-TYPE-ALERT, 3, 3, 0, 2, 0xff, ALERT-CLOSE-NOTIFY]
  err-lvl := catch: r-lvl.read-plaintext-handshake-chunk
  expect (err-lvl is TlsAlertException)
  expect-equals ALERT-ILLEGAL-PARAMETER (err-lvl as TlsAlertException).description
  expect-not (err-lvl as TlsAlertException).from-peer
  c-lvl.close
  s-lvl.close

  // SEC-4: Pre-handshake plaintext close_notify returns null cleanly without fatal alert.
  pair-cn := TestSocket.pair
  c-cn := pair-cn[0] as TestSocket
  s-cn := pair-cn[1] as TestSocket
  c-cn.record-writes = false
  s-cn.record-writes = true
  s-tls-cn := wrap-server-socket_ s-cn srv-cfg
  (RecordWriter c-cn.out TLS-AES-256-GCM-SHA384).write-plaintext-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
  expect-null s-tls-cn.in.read
  expect-not s-tls-cn.received-close-notify
  expect-equals 0 s-cn.recorded-writes.size
  c-cn.close

  // SEC-5: Control-record flood counter rejects > MAX-CONTROL-RECORDS_.
  pair-cnt := TestSocket.pair
  rr-cnt := RecordReader (pair-cnt[0] as TestSocket).in TLS-AES-128-GCM-SHA256
  16.repeat: rr-cnt.note-control-record
  expect-alert ALERT-UNEXPECTED-MESSAGE: rr-cnt.note-control-record
  (pair-cnt[0] as TestSocket).close
  (pair-cnt[1] as TestSocket).close

  // FUNC-1: Coalesced NewSessionTicket + KeyUpdate ending at record boundary succeeds,
  // while trailing bytes after KeyUpdate still fail.
  res-cfg := ClientConfig
      --trust-roots=[anchor]
      --preferred-groups=[GROUP-SECP384R1]
      --cipher-suites=[TLS-AES-128-GCM-SHA256]
      --on-session-ticket=(:: | _ | null)
  pair-ku := TestSocket.pair
  c-ku := pair-ku[0] as TestSocket
  s-ku := pair-ku[1] as TestSocket
  c-tls-ku := Socket.client c-ku --config=res-cfg --server-name="test.local"
  s-done-ku := monitor.Latch
  task::
    s-err := catch:
      suite := TLS-AES-128-GCM-SHA256
      ch := parse-raw-client-hello_ (read-client-hello-raw_ s-ku)
      s-eph := generate-ecdh-key-pair GROUP-SECP384R1
      sh := build-raw-server-hello_
          --random=(crypto.random --size=32)
          --session-id=ch.session-id
          --suite-id=suite.id
          --extensions=[ext-supported-versions-13_, ext-key-share-server_ GROUP-SECP384R1 (encode-ecdh-key-share GROUP-SECP384R1 s-eph)]
      rw := RecordWriter s-ku.out suite
      rr := RecordReader s-ku.in suite
      rr.allow-ccs = true
      rw.write-plaintext-handshake sh
      ks := KeySchedule suite
      ks.add-transcript ch.raw-bytes
      ks.add-transcript sh
      shared := compute-ecdh-shared-secret GROUP-SECP384R1 s-eph.private-key (ch.key-shares[GROUP-SECP384R1] as ByteArray)
      hs := ks.derive-handshake-secrets --early-secret=(ks.derive-early-secret) --shared-secret=shared --server-hello-transcript-hash=ks.transcript-hash
      rw.set-write-keys (TrafficKeys.from-secret suite hs.server-traffic-secret)
      rr.set-read-keys (TrafficKeys.from-secret suite hs.client-traffic-secret)
      ee := build-raw-encrypted-extensions_ []
      cert-msg := build-raw-certificate_ [leaf-der]
      ks.add-transcript ee
      ks.add-transcript cert-msg
      cert-hash := ks.transcript-hash
      ctx := "TLS 1.3, server CertificateVerify".to-byte-array
      signed := ByteArray (64 + ctx.size + 1 + cert-hash.size)
      signed.replace 0 CERTIFICATE-VERIFY-PAD
      signed.replace 64 ctx
      signed.replace (64 + ctx.size + 1) cert-hash
      sig := leaf-key.private-key.sign signed --hash=EcKey.SHA-384
      cv := build-certificate-verify --signature-scheme=SIGNATURE-ECDSA-SECP384R1-SHA384 --signature=sig
      ks.add-transcript cv
      s-fin := build-finished (ks.compute-finished-verify-data --base-key=hs.server-traffic-secret --transcript-hash=ks.transcript-hash)
      ks.add-transcript s-fin
      rw.write-encrypted (ee + cert-msg + cv + s-fin) --content-type=RECORD-TYPE-HANDSHAKE
      app := ks.derive-application-secrets --handshake-secret=hs.handshake-secret --server-finished-transcript-hash=ks.transcript-hash
      rw.set-write-keys (TrafficKeys.from-secret suite app.server-traffic-secret)
      // Read client Finished.
      rr.read-encrypted
      rr.set-read-keys (TrafficKeys.from-secret suite app.client-traffic-secret)
      // Coalesce NewSessionTicket + KeyUpdate in ONE record!
      nst := build-new-session-ticket --lifetime-seconds=60 --age-add=1 --nonce=#[1, 2] --ticket=(ByteArray 16: 0xaa)
      ku := build-key-update --request-update=false
      rw.write-encrypted (nst + ku) --content-type=RECORD-TYPE-HANDSHAKE
      next-secret := ks.derive-next-application-secret app.server-traffic-secret
      rw.set-write-keys (TrafficKeys.from-secret suite next-secret)
      rw.write-encrypted "after-coalesced-ku".to-byte-array
      rw.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
    s-done-ku.set s-err
  c-tls-ku.handshake
  expect-equals "after-coalesced-ku" c-tls-ku.in.read-all.to-string
  expect-null s-done-ku.get
  c-tls-ku.close
  s-ku.close

test-round2-memory-and-trust-roots_ -> none:
  // MEM-1: Multi-KB single-chunk record decrypts across 512-byte slices and
  // outbound writer reuses ping-pong scratch buffers across multiple records.
  suite := TLS-AES-256-GCM-SHA384
  wire-buf := io.Buffer
  rw := RecordWriter wire-buf suite --max-plaintext-size=2048
  keys-w := TrafficKeys --key=(ByteArray 32: 0x11) --iv=(ByteArray 12: 0x22)
  keys-r := TrafficKeys --key=(ByteArray 32: 0x11) --iv=(ByteArray 12: 0x22)
  rw.set-write-keys keys-w
  payload := ByteArray 5000: (it * 29 + 1) & 0xff
  rw.write-encrypted payload
  rw.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
  wire := wire-buf.bytes
  // Feed wire as a single chunk into RecordReader.
  rr := RecordReader (io.Reader wire) suite
  rr.set-read-keys keys-r
  got := io.Buffer
  while rec := rr.read-encrypted:
    got.write rec.read-all
  expect-equals payload got.bytes
  rw.close
  rr.close

  // TOIT-5 & MEM-3: CompactTrustAnchorList_ O(1) indexing, read-only enforcement,
  // and SubjectIndexedTrustRoots lookup.
  expect WEB-PKI-TRUST-ANCHORS.size >= 25
  first-anchor := WEB-PKI-TRUST-ANCHORS[0]
  last-anchor := WEB-PKI-TRUST-ANCHORS[WEB-PKI-TRUST-ANCHORS.size - 1]
  expect-not first-anchor.name.is-empty
  expect-not last-anchor.name.is-empty
  expect-throws-prefix "READ_ONLY": WEB-PKI-TRUST-ANCHORS.fill first-anchor
  expect-throws-prefix "READ_ONLY": WEB-PKI-TRUST-ANCHORS.replace 0 [first-anchor]
  seen-count := 0
  WEB-PKI-TRUST-ANCHORS.do --reversed: seen-count++
  expect-equals WEB-PKI-TRUST-ANCHORS.size seen-count
  matched := 0
  (WEB-PKI-TRUST-ANCHORS as SubjectIndexedTrustRoots).do-with-subject-dn last-anchor.subject-dn-der: | a/TrustAnchor |
    if a.spki-der == last-anchor.spki-der: matched++
  expect-equals 1 matched

test-round2-socket-and-config_ -> none:
  bundle := make-server-cert-and-anchor
  chain := bundle[0] as CertificateChain
  anchor := bundle[1] as TrustAnchor
  srv-cfg := ServerConfig --certificate=chain --record-size-limit=512 --enable-resumption=false
  cli-cfg := ClientConfig --trust-roots=[anchor]

  // TOIT-1: ServerSocket.accept throws NOT_CONNECTED when closed.
  closed-srv := ServerSocket (OneShotTcpServer_ null) srv-cfg
  expect-throws-prefix "NOT_CONNECTED": closed-srv.accept
  closed-srv.close
  expect-throws-prefix "NOT_CONNECTED": closed-srv.accept

  // TOIT-6: Exported alert constants and SUPPORTED-TLS12-SIGNATURE-SCHEMES.
  expect-equals 90 ALERT-USER-CANCELED
  expect-equals 112 ALERT-UNRECOGNIZED-NAME
  expect-equals 116 ALERT-CERTIFICATE-REQUIRED
  expect (SUPPORTED-TLS12-SIGNATURE-SCHEMES.contains SIGNATURE-RSA-PKCS1-SHA256)

  // FUNC-4: Client requires server-name when verify-hostname=true and validates SNI syntax.
  p-sni := TestSocket.pair
  expect-throws-prefix "INVALID_ARGUMENT":
    Socket.client (p-sni[0] as TestSocket) --config=cli-cfg
  expect-throws-prefix "INVALID_ARGUMENT":
    Socket.client (p-sni[0] as TestSocket) --config=cli-cfg --server-name="bad host!"
  (p-sni[0] as TestSocket).close
  (p-sni[1] as TestSocket).close

  // FUNC-5: Config validation checks.
  expect-throws-prefix "INVALID_ARGUMENT":
    ServerConfig --certificate=chain --alpn-protocols=[""]
  expect-throws-prefix "INVALID_ARGUMENT":
    ServerConfig --certificate=chain --cipher-suites=["not-a-suite"]
  expect-throws-prefix "INVALID_ARGUMENT":
    ClientConfig --trust-roots=["not-an-anchor"]

  // FUNC-3, TOIT-2, TOIT-6, FUNC-5 (server outbound record-size-limit):
  pair := TestSocket.pair
  c-raw := pair[0] as TestSocket
  s-raw := pair[1] as TestSocket
  c-tls := Socket.client c-raw --config=cli-cfg --server-name="test.local"
  s-tls := wrap-server-socket_ s-raw srv-cfg
  // Fresh Socket defaults to no-delay == true (uncorked).
  expect c-tls.no-delay
  expect s-tls.no-delay
  // Setting no-delay = false before handshake persists after handshake.
  c-tls.no-delay = false
  expect-not c-tls.no-delay
  s-done := monitor.Latch
  task::
    s-tls.handshake
    // Server outbound mtu honors ServerConfig.record-size-limit (512 - 1 = 511).
    expect (s-tls.mtu <= 511)
    s-tls.out.write (ByteArray 1200: it & 0xff)
    s-tls.out.close
    s-done.set true
  c-tls.handshake
  expect-not c-tls.no-delay
  expect-not c-raw.no-delay
  expect (c-tls.mtu < c-raw.mtu)
  // TOIT-2: socket.in.close stops subsequent reads immediately.
  c-tls.in.close
  expect-null c-tls.in.read
  c-tls.close
  s-done.get
