// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/** Tests that stalled connections can't lock other clients out of a server. */

import expect show *
import monitor
import net
import net.tcp

import ..src.tls13
import ..src.constants
import .audit-regression-test show make-server-cert-and-anchor

MAX-PENDING ::= 4

main:
  network := net.open
  bundle := make-server-cert-and-anchor
  server-config := ServerConfig --certificate=bundle[0] --max-pending-handshakes=MAX-PENDING
  client-config := ClientConfig --trust-roots=[bundle[1]]
  tcp-server := network.tcp-listen 0
  port := tcp-server.local-address.port
  server := ServerSocket tcp-server server-config
  results := []
  acceptor := task::
    while socket := server.accept:
      accepted := socket
      task::
        // Like an HTTP server: the handshake runs with the first read.
        result := null
        err := catch:
          if data := accepted.in.read:
            accepted.out.write data
            result = "echo"
        results.add (err or result)
        accepted.close

  request := :
    raw := network.tcp-connect "127.0.0.1" port
    client := Socket.client raw --config=client-config --server-name="test.local"
    with-timeout --ms=5_000:
      client.out.write "hello"
      expect-equals "hello" client.in.read.to-string
    client.close

  request.call
  expect-equals ["echo"] results

  // Connections that don't send anything, and connections that only send the
  // start of a ClientHello.
  [#[], #[RECORD-TYPE-HANDSHAKE, 3, 1, 2, 0, HS-CLIENT-HELLO, 0]].do: | start/ByteArray |
    results.clear
    stalled := List MAX-PENDING: network.tcp-connect "127.0.0.1" port
    if not start.is-empty: stalled.do: it.out.write start
    while server-config.pending-handshakes < MAX-PENDING: sleep --ms=5
    3.repeat: request.call
    // The first request took the place of the oldest stalled connection. The
    // other requests used the same one.
    sleep --ms=50
    expect-equals [null, "echo", "echo", "echo"] results
    expect-equals (MAX-PENDING - 1) server-config.pending-handshakes
    expect-null (with-timeout --ms=1_000: stalled.first.in.read)
    stalled.do: it.close
    while server-config.pending-handshakes > 0: sleep --ms=5

  acceptor.cancel
  server.close
  network.close
  print "server-admission-test: ALL PASSED"
