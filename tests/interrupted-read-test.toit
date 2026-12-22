// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/** Tests that a read that is interrupted while waiting doesn't cost the connection. */

import expect show *
import monitor

import ..src.tls13
import ..src.constants
import ..src.record
import .audit-regression-test show connected-tls-pair make-server-cert-and-anchor
import .test-helpers

connected-pair_ -> List:
  bundle := make-server-cert-and-anchor
  return connected-tls-pair
      --server-config=(ServerConfig --certificate=bundle[0])
      --client-config=(ClientConfig --trust-roots=[bundle[1]])

read-with-timeout_ socket/Socket -> any:
  return catch: with-timeout --ms=50: socket.in.read

/** The connection keeps working in both directions after an idle read timed out. */
test-timeout-on-idle-read:
  conns := connected-pair_
  client := conns[0] as Socket
  server := conns[1] as Socket
  // Once on the client, which has a pending session ticket, and once on the server.
  [[client, server], [server, client]].do: | sockets/List |
    reader := sockets[0] as Socket
    writer := sockets[1] as Socket
    3.repeat:
      expect-equals DEADLINE-EXCEEDED-ERROR (read-with-timeout_ reader)
    reader.out.write "ping"
    expect-equals "ping" writer.in.read.to-string
    writer.out.write "pong"
    expect-equals "pong" reader.in.read.to-string
  client.close
  expect-null server.in.read
  server.close

test-cancel-idle-reader:
  conns := connected-pair_
  client := conns[0] as Socket
  server := conns[1] as Socket
  done := monitor.Latch
  reader := task::
    try:
      client.in.read
    finally:
      critical-do: done.set null
  sleep --ms=50
  reader.cancel
  done.get
  client.out.write "ping"
  expect-equals "ping" server.in.read.to-string
  server.out.write "pong"
  expect-equals "pong" client.in.read.to-string
  client.close
  server.close

/** A part of a record header is not consumed, so waiting for the rest can be repeated. */
test-timeout-in-header:
  conns := connected-pair_
  client := conns[0] as Socket
  server := conns[1] as Socket
  server-raw := conns[3] as TestSocket
  // Drain the session ticket.
  read-with-timeout_ client
  latch := split-next-write_ server server-raw 3
  expect-equals DEADLINE-EXCEEDED-ERROR (read-with-timeout_ client)
  latch.set null
  expect-equals "hello" client.in.read.to-string
  client.close
  server.close

/** Once a part of a record is consumed the stream can't be resumed. */
test-timeout-in-record:
  conns := connected-pair_
  client := conns[0] as Socket
  server := conns[1] as Socket
  client-raw := conns[2] as TestSocket
  server-raw := conns[3] as TestSocket
  read-with-timeout_ client
  latch := split-next-write_ server server-raw 10
  expect-equals DEADLINE-EXCEEDED-ERROR (read-with-timeout_ client)
  expect client-raw.closed_
  expect-throw "CONNECTION_CLOSED": client.out.write "ping"
  latch.set null
  server.close

/**
Sends "hello" from the $server, but holds back everything after the first $size bytes
  of the record until the returned latch is set.
*/
split-next-write_ server/Socket raw/TestSocket size/int -> monitor.Latch:
  latch := monitor.Latch
  record := capture-record_ server raw "hello"
  raw.out.write record[..size]
  task::
    latch.get
    catch: raw.out.write record[size..]
  return latch

/** Returns the record for $text without delivering it to the peer. */
capture-record_ server/Socket raw/TestSocket text/string -> ByteArray:
  raw.record-writes = true
  raw.recorded-writes.clear
  server.out.write text
  raw.record-writes = false
  expect-equals 1 raw.recorded-writes.size
  // The peer hasn't been scheduled yet, so the chunk is still in the pipe.
  raw.out-q_.chunks_.remove-last
  return raw.recorded-writes.first

/** The TLS 1.2 record layer has its own read loop. */
test-tls12-records:
  suite := TLS-AES-128-GCM-SHA256
  keys := : TrafficKeys --key=(ByteArray 16: it) --iv=(ByteArray 4: it)
  pair := TestSocket.pair
  writer := RecordWriter (pair[0] as TestSocket).out suite
  writer.set-tls12-write-keys keys.call --explicit-nonce-size=8
  reader := RecordReader (pair[1] as TestSocket).in suite
  reader.set-tls12-read-keys keys.call --explicit-nonce-size=8

  expect-throw DEADLINE-EXCEEDED-ERROR: with-timeout --ms=20: reader.read-encrypted
  expect reader.is-resumable
  writer.write-encrypted "hello"
  expect-equals "hello" reader.read-encrypted.read-all.to-string
  expect-not reader.is-resumable

  (pair[0] as TestSocket).out.write #[RECORD-TYPE-APPLICATION-DATA, 3, 3, 0, 40, 0]
  expect-throw DEADLINE-EXCEEDED-ERROR: with-timeout --ms=20: reader.read-encrypted
  expect-not reader.is-resumable

main:
  test-timeout-on-idle-read
  test-cancel-idle-reader
  test-timeout-in-header
  test-timeout-in-record
  test-tls12-records
  print "interrupted-read-test: ALL PASSED"
