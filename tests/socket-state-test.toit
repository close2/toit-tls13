// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/** Tests using a socket from another task while its handshake is running. */

import expect show *
import monitor

import ..src.client show ClientHandshake_
import ..src.socket show HandshakeSession
import ..src.tls13
import .audit-regression-test show make-server-cert-and-anchor wrap-server-socket_
import .test-helpers

/**
Runs a handshake and calls the $at-end lambda with the client socket just before the
  handshake returns its session.

Returns the client socket, its raw socket, the server socket, the session and
  the error of the client's handshake.
*/
handshake_ at-end/Lambda -> List:
  bundle := make-server-cert-and-anchor
  config := ClientConfig --trust-roots=[bundle[1]]
  pair := TestSocket.pair
  raw := pair[0] as TestSocket
  server := wrap-server-socket_ (pair[1] as TestSocket) (ServerConfig --certificate=bundle[0])
  server-done := monitor.Latch
  task:: server-done.set (catch: server.handshake)
  client/Socket? := null
  session/HandshakeSession? := null
  client = Socket.with-handshake raw:: | sock _ |
    expect raw.no-delay
    session = ClientHandshake_.perform sock "test.local" config
    at-end.call client
    session
  err := catch: client.handshake
  server-done.get
  return [client, raw, server, session, err]

test-close-during-handshake:
  result := handshake_:: | client/Socket | client.close
  client := result[0] as Socket
  session := result[3] as HandshakeSession
  expect-equals "CONNECTION_CLOSED" result[4]
  expect-null client.record-reader_
  expect-null client.record-writer_
  [session.read-secret, session.write-secret].do: | secret/ByteArray |
    expect (secret.every: it == 0)
  expect-throw "CONNECTION_CLOSED": client.out.write "ping"
  (result[2] as Socket).close

test-no-delay-during-handshake:
  [true, false].do: | value/bool |
    result := handshake_:: | client/Socket |
      client.no-delay = value
      expect-equals value client.no-delay
    client := result[0] as Socket
    raw := result[1] as TestSocket
    expect-null result[4]
    expect-equals value client.no-delay
    expect-equals value raw.no-delay
    client.close
    (result[2] as Socket).close

  // Unchanged if it isn't set during the handshake.
  result := handshake_:: null
  expect-not (result[1] as TestSocket).no-delay
  (result[0] as Socket).close
  (result[2] as Socket).close

main:
  test-close-during-handshake
  test-no-delay-during-handshake
  print "socket-state-test: ALL PASSED"
