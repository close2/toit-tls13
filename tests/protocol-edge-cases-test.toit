// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/** Handshake and post-handshake messages in unusual (legal and illegal) records. */

import crypto
import crypto.ec show EcKey EcKeyPair
import expect show *
import io
import monitor

import ..src.certificate show CERTIFICATE-VERIFY-PAD
import ..src.handshake-codec
import ..src.key-schedule
import ..src.record
import ..src.ticket show build-new-session-ticket
import ..src.tls13
import .audit-regression-test show *
import .test-helpers

SUITE ::= TLS-AES-128-GCM-SHA256

/** A scripted TLS 1.3 server. */
class ScriptedServer:
  raw_/TestSocket
  bundle_/List
  keys_/KeySchedule? := null
  secrets_/HandshakeSecrets? := null
  writer/RecordWriter
  reader/RecordReader
  // The messages from EncryptedExtensions to Finished.
  messages/List := []

  constructor .raw_ .bundle_:
    writer = RecordWriter raw_.out SUITE
    reader = RecordReader raw_.in SUITE

  /** Sends the ServerHello, and prepares the rest of the flight. */
  start -> none:
    client-hello := parse-raw-client-hello_ (read-client-hello-raw_ raw_)
    key := generate-ecdh-key-pair GROUP-SECP384R1
    server-hello := build-raw-server-hello_
        --random=(crypto.random --size=32)
        --session-id=client-hello.session-id
        --suite-id=SUITE.id
        --extensions=[ext-supported-versions-13_, ext-key-share-server_ GROUP-SECP384R1 (encode-ecdh-key-share GROUP-SECP384R1 key)]
    writer.write-plaintext-handshake server-hello
    keys_ = KeySchedule SUITE
    keys_.add-transcript client-hello.raw-bytes
    keys_.add-transcript server-hello
    shared := compute-ecdh-shared-secret GROUP-SECP384R1 key.private-key client-hello.key-shares[GROUP-SECP384R1]
    secrets_ = keys_.derive-handshake-secrets
        --early-secret=keys_.derive-early-secret
        --shared-secret=shared
        --server-hello-transcript-hash=keys_.transcript-hash
    writer.set-write-keys (TrafficKeys.from-secret SUITE secrets_.server-traffic-secret)
    reader.set-read-keys (TrafficKeys.from-secret SUITE secrets_.client-traffic-secret)
    reader.allow-ccs = true

    add_ (build-raw-encrypted-extensions_ [])
    add_ (build-raw-certificate_ [bundle_[3]])
    signed := CERTIFICATE-VERIFY-PAD + "TLS 1.3, server CertificateVerify".to-byte-array + #[0] + keys_.transcript-hash
    signature := (bundle_[2] as EcKeyPair).private-key.sign signed --hash=EcKey.SHA-384
    add_ (build-certificate-verify --signature-scheme=SIGNATURE-ECDSA-SECP384R1-SHA384 --signature=signature)
    add_ (build-finished
        keys_.compute-finished-verify-data
            --base-key=secrets_.server-traffic-secret
            --transcript-hash=keys_.transcript-hash)

  add_ message/ByteArray -> none:
    messages.add message
    keys_.add-transcript message

  flight -> ByteArray:
    result := #[]
    messages.do: result += it
    return result

  write-handshake data/ByteArray -> none:
    writer.write-encrypted data --content-type=RECORD-TYPE-HANDSHAKE

  /** Writes a record without any content, which $RecordWriter doesn't support. */
  write-empty-application-data -> none:
    header := #[RECORD-TYPE-APPLICATION-DATA, 3, 3, 0, 1 + SUITE.tag-size]
    keys := writer.write-keys_
    encryptor := SUITE.new-encryptor keys.key keys.next-nonce
    raw_.out.write header
    raw_.out.write (encryptor.encrypt #[RECORD-TYPE-APPLICATION-DATA] --authenticated-data=header)

  /** Switches to the application keys. Returns the secret of the server. */
  finish -> ByteArray:
    app := keys_.derive-application-secrets
        --handshake-secret=secrets_.handshake-secret
        --server-finished-transcript-hash=keys_.transcript-hash
    writer.set-write-keys (TrafficKeys.from-secret SUITE app.server-traffic-secret)
    return app.server-traffic-secret

  write-key-update-and-rotate message/ByteArray secret/ByteArray -> none:
    write-handshake message
    writer.set-write-keys (TrafficKeys.from-secret SUITE (keys_.derive-next-application-secret secret))

  close-notify -> none:
    writer.write-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY

BUNDLE ::= make-server-cert-and-anchor

/**
Runs $script with a $ScriptedServer that has sent its ServerHello.

Returns what the client received, or throws its error.
*/
run script/Lambda --on-session-ticket/Lambda?=null -> ByteArray:
  pair := TestSocket.pair
  config := ClientConfig
      --trust-roots=[BUNDLE[1]]
      --preferred-groups=[GROUP-SECP384R1]
      --cipher-suites=[SUITE]
      --on-session-ticket=on-session-ticket
  client := Socket.client pair[0] --config=config --server-name="test.local"
  done := monitor.Latch
  // The client may close the connection before the script is done.
  task:: done.set (catch --trace=(: it != "Broken pipe"):
    server := ScriptedServer pair[1] BUNDLE
    server.start
    script.call server
    (pair[1] as TestSocket).out.close)
  try:
    return client.in.read-all
  finally:
    client.close
    error := done.get
    expect (error == null or error == "Broken pipe")

test-handshake-records:
  // One record per message, one record for all messages, and tiny records.
  expect-equals "hello".to-byte-array
      run:: | server/ScriptedServer |
        server.messages.do: server.write-handshake it
        server.finish
        server.writer.write-encrypted "hello"
        server.close-notify
  [16384, 100].do: | size/int |
    expect-equals "hello".to-byte-array
        run:: | server/ScriptedServer |
          server.writer.set-max-plaintext-size size
          server.write-handshake server.flight
          server.finish
          server.writer.write-encrypted "hello"
          server.close-notify

  // Data after the Finished message in the same record. The last bytes of a
  // record are decrypted separately.
  expect-alert ALERT-UNEXPECTED-MESSAGE:
    run:: | server/ScriptedServer |
      flight := server.flight
      server.write-handshake flight[..flight.size - 32]
      server.write-handshake flight[flight.size - 32..] + #[HS-KEY-UPDATE, 0, 0, 1]

test-application-data-in-handshake:
  // Application data is an error before the Finished message, even if it is empty.
  expect-alert ALERT-UNEXPECTED-MESSAGE:
    run:: | server/ScriptedServer |
      server.write-handshake server.messages[0]
      server.write-empty-application-data
      server.messages[1..].do: server.write-handshake it
      server.finish
      server.close-notify
  // Afterwards it is fine.
  expect-equals "hello".to-byte-array
      run:: | server/ScriptedServer |
        server.write-handshake server.flight
        server.finish
        server.write-empty-application-data
        server.writer.write-encrypted "hello"
        server.close-notify

ticket_ -> ByteArray:
  return build-new-session-ticket --lifetime-seconds=60 --age-add=1 --nonce=#[1] --ticket=(ByteArray 16)

test-key-update-after-ticket:
  tickets := 0
  received := run --on-session-ticket=(:: tickets++):: | server/ScriptedServer |
    server.write-handshake server.flight
    secret := server.finish
    server.write-key-update-and-rotate ticket_ + (build-key-update --request-update=false) secret
    server.writer.write-encrypted "new keys"
    server.close-notify
  expect-equals "new keys" received.to-string
  expect-equals 1 tickets

  // The messages after a KeyUpdate would need the new keys.
  expect-alert ALERT-UNEXPECTED-MESSAGE:
    run:: | server/ScriptedServer |
      server.write-handshake server.flight
      secret := server.finish
      server.write-key-update-and-rotate (build-key-update --request-update=false) + ticket_ secret

test-many-tickets-in-record:
  tickets := 0
  send := :: | server/ScriptedServer count/int |
    server.write-handshake server.flight
    server.finish
    server.writer.set-max-plaintext-size 16384
    all := #[]
    count.repeat: all += ticket_
    server.write-handshake all
    server.close-notify
  run --on-session-ticket=(:: tickets++):: send.call it 10
  expect-equals 10 tickets
  tickets = 0
  expect-alert ALERT-UNEXPECTED-MESSAGE:
    run --on-session-ticket=(:: tickets++):: send.call it 300
  expect tickets <= 16

test-close-notify-before-client-hello:
  [true, false].do: | read/bool |
    pair := TestSocket.pair
    raw := pair[1] as TestSocket
    raw.record-writes = true
    server := wrap-server-socket_ raw (ServerConfig --certificate=BUNDLE[0])
    (RecordWriter pair[0].out SUITE).write-plaintext-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
    if read: expect-null server.in.read
    else: expect-throw io.Reader.UNEXPECTED-END-OF-READER: server.handshake
    // It isn't an error, so there is no alert.
    expect raw.recorded-writes.is-empty
    server.close

  // In the middle of the ClientHello it is an error.
  pair := TestSocket.pair
  server := wrap-server-socket_ pair[1] (ServerConfig --certificate=BUNDLE[0])
  writer := RecordWriter pair[0].out SUITE
  writer.write-plaintext-handshake #[HS-CLIENT-HELLO, 0, 0, 40, 3, 3]
  writer.write-plaintext-alert ALERT-LEVEL-WARNING ALERT-CLOSE-NOTIFY
  expect-alert ALERT-DECODE-ERROR: server.in.read
  server.close

main:
  test-handshake-records
  test-application-data-in-handshake
  test-key-update-after-ticket
  test-many-tickets-in-record
  test-close-notify-before-client-hello
  print "protocol-edge-cases-test: ALL PASSED"
