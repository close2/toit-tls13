// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
Tests that a handshake releases the server's certificates once it has verified
  them, and that an idle connection doesn't hold on to buffers.
*/

import crypto.ec show EcKey EcKeyPair
import expect show *
import monitor
import net
import net.tcp
import system

import ..src.cipher-suite
import ..src.key-schedule
import ..src.record
import ..src.tls13
import .test-helpers

live-memory -> int:
  return (system.process-stats --gc)[system.STATS-INDEX-ALLOCATED-MEMORY]

/** A $TestSocket that measures the live memory of the process at each read. */
class MeasuringSocket extends TestSocket:
  measurements/List := []

  constructor in-q/TestPipe out-q/TestPipe:
    super in-q out-q

  read_ -> ByteArray?:
    chunk := super
    // Everything the peer sent before is consumed, and $chunk is still alive.
    measurements.add live-memory
    return chunk

/** A server socket that returns $raw_ from its only `accept`. */
class OneShotTcpServer_ implements tcp.ServerSocket:
  raw_/tcp.Socket

  constructor .raw_:

  accept -> tcp.Socket?: return raw_
  local-address -> net.SocketAddress: return raw_.local-address
  close -> none:

test-certificates-are-released -> none:
  ca-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  ca-der := make-test-certificate
      --subject-key=ca-key
      --subject-cn="Test Root CA"
      --is-ca
  leaf-key := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  // Many names make the certificate as big as a whole chain of a public server.
  names := List 400: "host-$(%03d it).example.com"
  names.add "test.local"
  leaf-der := make-test-certificate
      --subject-key=leaf-key
      --issuer-key=ca-key
      --subject-cn="test.local"
      --issuer-cn="Test Root CA"
      --dns-names=names
      --serial=2
  names = []
  expect leaf-der.size > 8_000

  server-config := ServerConfig
      --certificate=(CertificateChain --certificates=[leaf-der] --private-key=leaf-key.private-key)
      --no-enable-resumption
  // With small records, the last record of the server's flight doesn't contain
  // any part of the certificate message.
  client-config := ClientConfig
      --trust-roots=[TrustAnchor.from-der ca-der]
      --record-size-limit=128

  // The first handshake initializes lazy globals. Only measure the second one.
  growth := 0
  2.repeat:
    client-to-server := TestPipe
    server-to-client := TestPipe
    client-raw := MeasuringSocket server-to-client client-to-server
    server-raw := TestSocket client-to-server server-to-client
    client := Socket.client client-raw --config=client-config --server-name="test.local"
    server := (ServerSocket (OneShotTcpServer_ server-raw) server-config).accept as Socket
    server-done := monitor.Latch
    task:: server-done.set (catch: server.handshake)
    client.handshake
    expect-null server-done.get
    // The first read returned the ServerHello, and the last one the end of the
    // server's flight, which comes after the certificates.
    growth = client-raw.measurements.last - client-raw.measurements.first
    print "live memory at the end of the server's flight: +$growth (certificate: $leaf-der.size)"
    client.close
    server.close
  expect growth < leaf-der.size

test-wire-buffer-size -> none:
  pipe := TestPipe
  socket := TestSocket pipe pipe
  suite := TLS-AES-128-GCM-SHA256
  writer := RecordWriter socket.out suite --max-plaintext-size=2048
  writer.set-write-keys (TrafficKeys --key=(ByteArray 16) --iv=(ByteArray 12))
  expect-null writer.wire-buf_

  writer.write-handshake-flight (ByteArray 3000)
  writer.flush-handshake-flight
  // The buffer of the handshake is not kept.
  expect-null writer.wire-buf_

  writer.write-encrypted (ByteArray 20)
  expect writer.wire-buf_.size <= 256
  small := writer.wire-buf_
  writer.write-encrypted (ByteArray 30)
  expect-identical small writer.wire-buf_
  // The buffer grows with the records, but not further than necessary.
  writer.write-encrypted (ByteArray 5000)
  expect-equals (5 + 2048 + 1 + 16) writer.wire-buf_.size

test-transcripts-are-released -> none:
  collector := TranscriptCollector_ [TLS-AES-128-GCM-SHA256, TLS-AES-256-GCM-SHA384]
  sha256 := collector.hashers_[32]
  sha384 := collector.hashers_[48]
  taken := collector.take-hasher 32
  expect-identical sha256 taken
  expect-throw "ALREADY_CLOSED": sha384.add #[1]
  key-schedule := KeySchedule.from-hasher TLS-AES-128-GCM-SHA256 taken
  key-schedule.add-transcript #[1]
  key-schedule.drop-transcript
  expect-throw "ALREADY_CLOSED": sha256.add #[1]
  // Dropping it again, as the cleanup of the handshake does, is fine.
  key-schedule.drop-transcript

main:
  test-certificates-are-released
  test-wire-buffer-size
  test-transcripts-are-released
  print "memory-test: ALL PASSED"
