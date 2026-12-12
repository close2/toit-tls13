// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
TLS 1.2 client handshakes against a scripted in-memory server, including
  servers that misbehave or send unusual (but legal) message sequences.
*/

import crypto
import crypto.ec show EcKey EcKeyPair
import crypto.sha show Sha256
import expect show *
import io
import io show BIG-ENDIAN
import monitor

import ..src.constants
import ..src.handshake-codec
import ..src.key-schedule
import ..src.record
import ..src.cipher-suite
import ..src.tls13
import ..src.tls12-client show tls12-prf
import .test-helpers

make-bundle -> List:
  ca-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  ca-der := make-test-certificate --subject-key=ca-key --subject-cn="Test Root CA" --is-ca=true --serial=1
  leaf-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP256R1
  leaf-der := make-test-certificate --subject-key=leaf-key --issuer-key=ca-key --subject-cn="test.local" --issuer-cn="Test Root CA" --dns-names=["test.local"] --serial=2
  return [TrustAnchor.from-der ca-der, leaf-key, leaf-der]

ext_ t/int p/ByteArray -> ByteArray:
  out := ByteArray 4 + p.size
  BIG-ENDIAN.put-uint16 out 0 t
  BIG-ENDIAN.put-uint16 out 2 p.size
  out.replace 4 p
  return out

read-ch_ rr/RecordReader -> ByteArray:
  buf := io.Buffer
  first := rr.read-plaintext-handshake-chunk
  buf.write first
  total := 4 + (BIG-ENDIAN.uint24 first 1)
  while buf.size < total: buf.write rr.read-plaintext-handshake-chunk
  return buf.bytes

SUITE ::= TLS-AES-128-GCM-SHA256

/**
quirk: string selecting misbehaviour.
*/
run-server s-raw/TestSocket bundle/List quirk/string -> none:
  leaf-key := bundle[1] as EcKeyPair
  leaf-der := bundle[2] as ByteArray
  rr := RecordReader s-raw.in SUITE
  rw := RecordWriter s-raw.out SUITE
  ch := read-ch_ rr
  client-random := ch[6..38]
  transcript := Sha256
  transcript.add ch
  srv-random := crypto.random --size=32
  exts := io.Buffer
  exts.write (ext_ EXT-EXTENDED-MASTER-SECRET #[])
  exts.write (ext_ EXT-RENEGOTIATION-INFO #[0])
  eb := exts.bytes
  body := io.Buffer
  body.big-endian.write-uint16 0x0303
  body.write srv-random
  body.write-byte 0
  body.big-endian.write-uint16 0xc02b
  body.write-byte 0
  body.big-endian.write-uint16 eb.size
  body.write eb
  sh := encode-handshake-message HS-SERVER-HELLO body.bytes
  cert-body := ByteArray 6 + leaf-der.size
  BIG-ENDIAN.put-uint24 cert-body 0 3 + leaf-der.size
  BIG-ENDIAN.put-uint24 cert-body 3 leaf-der.size
  cert-body.replace 6 leaf-der
  cert := encode-handshake-message HS-CERTIFICATE cert-body
  eph := generate-ecdh-key-pair GROUP-SECP256R1
  pt := encode-ecdh-key-share GROUP-SECP256R1 eph
  params := ByteArray 4 + pt.size
  params[0] = 3
  BIG-ENDIAN.put-uint16 params 1 GROUP-SECP256R1
  params[3] = pt.size
  params.replace 4 pt
  sig := leaf-key.private-key.sign (client-random + srv-random + params) --hash=EcKey.SHA-256
  ske-body := ByteArray params.size + 4 + sig.size
  ske-body.replace 0 params
  BIG-ENDIAN.put-uint16 ske-body params.size 0x0403
  BIG-ENDIAN.put-uint16 ske-body (params.size + 2) sig.size
  ske-body.replace (params.size + 4) sig
  ske := encode-handshake-message HS-SERVER-KEY-EXCHANGE ske-body
  shd := encode-handshake-message HS-SERVER-HELLO-DONE #[]
  flight := sh + cert + ske + shd
  [sh, cert, ske, shd].do: transcript.add it
  if quirk == "split1":
    // Every handshake byte in its own record.
    flight.size.repeat: rw.write-plaintext-handshake flight it (it + 1)
  else if quirk == "warn-alert":
    rw.write-plaintext-alert 1 112
    rw.write-plaintext-handshake flight
  else if quirk == "hello-request-in-flight":
    hr := encode-handshake-message HS-HELLO-REQUEST #[]
    rw.write-plaintext-handshake (sh + hr + cert + hr + ske + shd)
  else if quirk == "hello-request-split":
    // A HelloRequest split across records, in the middle of the flight.
    hr := encode-handshake-message HS-HELLO-REQUEST #[]
    rw.write-plaintext-handshake (sh + cert + hr[..2])
    rw.write-plaintext-handshake (hr[2..] + ske + shd)
  else if quirk == "hello-request-after-done":
    rw.write-plaintext-handshake (flight + (encode-handshake-message HS-HELLO-REQUEST #[]))
  else if quirk == "hello-request-with-body":
    rw.write-plaintext-handshake (sh + cert + (encode-handshake-message HS-HELLO-REQUEST #[0]) + ske + shd)
  else if quirk == "too-many-hello-requests":
    hr := encode-handshake-message HS-HELLO-REQUEST #[]
    hrs := ByteArray 0
    20.repeat: hrs += hr
    rw.write-plaintext-handshake (sh + cert + hrs + ske + shd)
  else if quirk == "ccs-early":
    rw.write-plaintext-handshake sh
    rw.write-change-cipher-spec
    rw.write-plaintext-handshake (cert + ske + shd)
  else:
    rw.write-plaintext-handshake flight
  // Client flight.
  ckeb := io.Buffer
  first := rr.read-plaintext-handshake-chunk
  ckeb.write first
  total := 4 + (BIG-ENDIAN.uint24 first 1)
  while ckeb.size < total: ckeb.write rr.read-plaintext-handshake-chunk
  cke := ckeb.bytes
  expect-equals HS-CLIENT-KEY-EXCHANGE cke[0]
  transcript.add cke
  pre := compute-ecdh-shared-secret GROUP-SECP256R1 eph.private-key cke[5..]
  master := tls12-prf SUITE pre "extended master secret" transcript.clone.get 48
  kb := tls12-prf SUITE master "key expansion" (srv-random + client-random) 40
  ck := TrafficKeys --key=kb[0..16].copy --iv=kb[32..36].copy
  sk := TrafficKeys --key=kb[16..32].copy --iv=kb[36..40].copy
  rr.read-tls12-change-cipher-spec
  rr.set-tls12-read-keys ck --explicit-nonce-size=8
  rec := rr.read-encrypted
  cfin := rec.read-all
  expected := tls12-prf SUITE master "client finished" transcript.clone.get 12
  expect-equals (encode-handshake-message HS-FINISHED expected) cfin
  transcript.add cfin
  sv := tls12-prf SUITE master "server finished" transcript.clone.get 12
  sfin := encode-handshake-message HS-FINISHED sv
  rw.write-change-cipher-spec
  rw.set-tls12-write-keys sk --explicit-nonce-size=8
  if quirk == "appdata-before-fin":
    rw.write-encrypted "x".to-byte-array
  if quirk == "bad-fin":
    sfin[5] ^= 1
  if quirk == "hr-before-fin":
    rw.write-encrypted (encode-handshake-message HS-HELLO-REQUEST #[]) --content-type=RECORD-TYPE-HANDSHAKE
  if quirk == "hr-after-fin":
    rw.write-encrypted (sfin + (encode-handshake-message HS-HELLO-REQUEST #[])) --content-type=RECORD-TYPE-HANDSHAKE
  else:
    rw.write-encrypted sfin --content-type=RECORD-TYPE-HANDSHAKE
  if quirk == "post-hr":
    rw.write-encrypted (encode-handshake-message HS-HELLO-REQUEST #[]) --content-type=RECORD-TYPE-HANDSHAKE
  rw.write-encrypted "hello".to-byte-array
  // Read client app data.
  r := rr.read-encrypted
  expect-equals "pong" r.read-all.to-string

/** Runs a handshake against the server with $quirk and returns the client error, or null. */
run quirk/string -> any:
  bundle := make-bundle
  cfg := ClientConfig --trust-roots=[bundle[0]]
  pair := TestSocket.pair
  c-raw := pair[0] as TestSocket
  s-raw := pair[1] as TestSocket
  c := Socket.client c-raw --config=cfg --server-name="test.local"
  done := monitor.Latch
  task::
    e := catch --trace=false: run-server s-raw bundle quirk
    done.set e
  err := catch:
    c.handshake
    expect-equals TLS-VERSION-12 c.protocol-version
    expect-equals "hello" c.in.read.to-string
    c.out.write "pong"
  c.close
  s-raw.close
  server-err := done.get
  if not err and server-err: throw "$quirk: server failed: $server-err"
  return err

expect-success quirk/string -> none:
  err := run quirk
  if err: throw "$quirk: unexpected client error: $err"
  print "ok: $quirk"

expect-failure quirk/string description/int -> none:
  err := run quirk
  expect (err is TlsAlertException)
  expect-equals description (err as TlsAlertException).description
  print "ok: $quirk (failed as expected: $err)"

main:
  expect-success "ok"
  // Every handshake byte in its own record.
  expect-success "split1"
  // Warning alerts are not fatal in TLS 1.2.
  expect-success "warn-alert"
  // HelloRequest is ignored while negotiating (RFC 5246 Section 7.4.1.1) and
  // is not part of the transcript; otherwise the Finished checks would fail.
  expect-success "hello-request-in-flight"
  expect-success "hello-request-split"
  expect-success "hello-request-after-done"
  expect-success "hr-before-fin"
  expect-success "hr-after-fin"
  expect-success "post-hr"
  expect-failure "hello-request-with-body" ALERT-DECODE-ERROR
  expect-failure "too-many-hello-requests" ALERT-UNEXPECTED-MESSAGE
  expect-failure "ccs-early" ALERT-UNEXPECTED-MESSAGE
  expect-failure "appdata-before-fin" ALERT-UNEXPECTED-MESSAGE
  expect-failure "bad-fin" ALERT-DECRYPT-ERROR
  print "tls12-handshake-test: ALL PASSED"
