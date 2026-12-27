// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/** Tests using a socket from another task while its handshake is running. */

import expect show *
import monitor

import ..src.client show ClientHandshake_
import ..src.socket show HandshakeSession
import ..src.tls13
import .audit-regression-test show expect-throws-prefix make-server-cert-and-anchor wrap-server-socket_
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

  // By default, nothing delays the data.
  result := handshake_:: null
  client := result[0] as Socket
  expect client.no-delay
  expect (result[1] as TestSocket).no-delay
  client.close
  (result[2] as Socket).close

test-no-delay-before-handshake:
  pair := TestSocket.pair
  raw := pair[0] as TestSocket
  client := Socket.client raw --server-name="test.local"
  // Restoring the old value must not cork the socket.
  expect client.no-delay
  client.no-delay = false
  expect-not client.no-delay
  client.no-delay = true
  expect client.no-delay
  client.close

test-close-in:
  result := handshake_:: null
  client := result[0] as Socket
  server := result[2] as Socket
  server.out.write "one"
  server.out.write "two"
  expect-equals "one" client.in.read.to-string
  client.in.close
  expect-null client.in.read
  // The other direction still works.
  client.out.write "ping"
  expect-equals "ping" server.in.read.to-string
  client.close
  server.close

test-missing-server-name:
  raw := TestSocket.pair[0] as TestSocket
  expect-throw "INVALID_ARGUMENT: server-name is required unless verify-hostname is false":
    Socket.client raw
  (Socket.client raw --config=(ClientConfig --no-verify-hostname)).close

test-server-config:
  certificate := make-server-cert-and-anchor[0]
  [[""], ["x" * 256], [1]].do: | protocols/List |
    expect-throws-prefix "INVALID_ARGUMENT": ServerConfig --certificate=certificate --alpn-protocols=protocols
    expect-throws-prefix "INVALID_ARGUMENT": ClientConfig --alpn-protocols=protocols
  expect-throws-prefix "INVALID_ARGUMENT": ServerConfig --certificate=certificate --cipher-suites=["AES"]

main:
  test-close-during-handshake
  test-no-delay-during-handshake
  test-no-delay-before-handshake
  test-close-in
  test-missing-server-name
  test-server-config
  print "socket-state-test: ALL PASSED"
