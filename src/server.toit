// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.ec show EcKey EcKeyPair
import io
import io show BIG-ENDIAN
import monitor
import net
import net.tcp

import .alert
import .certificate
import .cipher-suite
import .constant-time
import .constants
import .handshake-codec
import .key-schedule
import .record
import .socket
import .ticket

/**
Configuration for a TLS 1.3 $ServerSocket.
*/
class ServerConfig:
  /** Default outgoing and incoming `record_size_limit` when client offers RFC 8449. */
  static DEFAULT-RECORD-SIZE-LIMIT ::= 2048
  /** Maximum RFC 8446 Section 4.6.1 `NewSessionTicket` lifetime (7 days). */
  static MAX-TICKET-LIFETIME-S ::= MAX-SESSION-TICKET-LIFETIME-S
  /** Default bound on simultaneously pending (not yet completed) handshakes. */
  static DEFAULT-MAX-PENDING-HANDSHAKES ::= 4

  /** Server certificate chain and matching P-384/P-521 private key. */
  certificate/CertificateChain
  /** Enabled TLS 1.3 cipher suites in server preference order. */
  cipher-suites/List
  /** Enabled ALPN protocol names in server preference order. */
  alpn-protocols/List
  /** Maximum duration allowed for completing a TLS 1.3 handshake. */
  handshake-timeout/Duration
  /** Whether to issue and accept stateless `NewSessionTicket` PSK resumption. */
  enable-resumption/bool
  /** Lifetime advertised and enforced for issued session tickets (<= 7 days). */
  ticket-lifetime/Duration
  /** Maximum inner plaintext size advertised via `record_size_limit` when solicited. */
  record-size-limit/int
  /** Optional TTL to reuse the server's ephemeral `secp384r1` key share across connections. */
  ephemeral-key-ttl/Duration?
  /** Maximum number of concurrent P-384 asymmetric handshakes (bounds transient C scratch heap). */
  max-concurrent-handshakes/int
  /**
  Maximum number of handshakes in progress at the same time.

  Each pending handshake holds record buffers, transcript hashers and its flight
    buffer for up to $handshake-timeout. If this many are pending when another
    connection starts its handshake, the oldest one that still waits for its
    `ClientHello` is closed. This way, connections that don't send anything
    (like the preconnects of browsers) can't lock out other clients. If there
    is none, the new connection is closed immediately (without blocking `accept`).
  */
  max-pending-handshakes/int
  /** Whether $RecordReader rejects unauthenticated TCP `FIN` without `close_notify`. */
  require-close-notify/bool

  handshake-semaphore_/monitor.Semaphore
  eph-mutex_/monitor.Mutex := monitor.Mutex
  ticket-sealer_/TicketSealer
  cached-eph-key_/EcKeyPair? := null
  cached-eph-expires-us_/int := 0
  // The $PendingHandshake_ objects, oldest first.
  pending-handshakes_/List := []

  constructor
      --.certificate
      --.cipher-suites=[TLS-AES-256-GCM-SHA384]
      --.alpn-protocols=["http/1.1"]
      --.handshake-timeout=(Duration --s=10)
      --.enable-resumption=true
      --.ticket-lifetime=(Duration --h=12)
      --.record-size-limit=DEFAULT-RECORD-SIZE-LIMIT
      --.ephemeral-key-ttl=null
      --.max-concurrent-handshakes=1
      --.max-pending-handshakes=DEFAULT-MAX-PENDING-HANDSHAKES
      --.require-close-notify=true
      --ticket-key/ByteArray?=null:
    if cipher-suites.is-empty:
      throw "INVALID_ARGUMENT: cipher-suites must not be empty"
    cipher-suites.do:
      if it is not CipherSuite: throw "INVALID_ARGUMENT: cipher-suites must contain CipherSuite objects"
    validate-alpn-protocols alpn-protocols
    if max-concurrent-handshakes < 1:
      throw "INVALID_ARGUMENT: max-concurrent-handshakes must be >= 1"
    if max-pending-handshakes < 1:
      throw "INVALID_ARGUMENT: max-pending-handshakes must be >= 1"
    if record-size-limit < 64 or record-size-limit > MAX-PLAINTEXT-SIZE + 1:
      throw "INVALID_ARGUMENT: record-size-limit out of range"
    if ticket-lifetime.in-s <= 0 or ticket-lifetime.in-s > MAX-TICKET-LIFETIME-S:
      throw "INVALID_ARGUMENT: ticket-lifetime must be between 1s and 7 days"
    handshake-semaphore_ = monitor.Semaphore --count=max-concurrent-handshakes
    ticket-sealer_ = TicketSealer ticket-key

  /** Whether ephemeral `secp384r1` keys are cached across connections. */
  is-ephemeral-cached -> bool:
    return ephemeral-key-ttl != null

  /** Number of handshakes currently in progress. */
  pending-handshakes -> int:
    return pending-handshakes_.size

  /**
  Registers a new handshake on the $raw-socket.

  If too many handshakes are pending, sheds the oldest one that still waits for
    its `ClientHello`. Returns `null` if there is none.
  */
  // Tasks are cooperatively scheduled, and nothing yields before the list is
  // updated, so this cannot race.
  try-begin-handshake_ raw-socket/tcp.Socket -> PendingHandshake_?:
    shed/PendingHandshake_? := null
    if pending-handshakes_.size >= max-pending-handshakes:
      pending-handshakes_.do: | pending/PendingHandshake_ |
        if not shed and pending.is-waiting-for-client: shed = pending
      if not shed: return null
      pending-handshakes_.remove shed
    result := PendingHandshake_ raw-socket
    pending-handshakes_.add result
    if shed: shed.shed
    return result

  end-handshake_ handshake/PendingHandshake_ -> none:
    pending-handshakes_.remove handshake

  /**
  Returns an ephemeral `secp384r1` key pair (safe across concurrent tasks).

  A replaced cached key is only dropped, never zeroed, because a concurrent
    handshake may still be using it.
  */
  acquire-ephemeral-key-pair -> EcKeyPair:
    if ephemeral-key-ttl:
      eph-mutex_.do:
        now-us := Time.monotonic-us
        if cached-eph-key_ and now-us < cached-eph-expires-us_:
          return cached-eph-key_
        kp := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
        cached-eph-key_ = kp
        cached-eph-expires-us_ = now-us + ephemeral-key-ttl.in-us
        return kp
    return EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1

  /**
  Opens a sealed ticket for tests or inspection; returns `null` if invalid, expired,
    or bound to a different $server-name (SNI) / $alpn.
  */
  open-ticket ticket/ByteArray --server-name/string?=null --alpn/string?=null -> OpenedTicket?:
    return ticket-sealer_.open ticket
        --max-lifetime=ticket-lifetime
        --binding=(TicketSealer.binding --server-name=server-name --alpn=alpn)

/** A server handshake in progress. */
class PendingHandshake_:
  raw-socket_/tcp.Socket
  /**
  Whether the client hasn't sent its complete `ClientHello` yet (including the
    second one after a `HelloRetryRequest`).

  Until then the client hasn't invested anything, and neither has the server.
  */
  is-waiting-for-client/bool := true
  /** Whether the handshake was given up in favor of a newer connection. */
  is-shed/bool := false

  constructor .raw-socket_:

  /** Closes the connection, which wakes the task that waits for the client. */
  shed -> none:
    is-shed = true
    catch: raw-socket_.close

/**
TLS 1.3 `net.tcp.ServerSocket` wrapper suitable for `http.Server.listen`.

`accept` returns a lazy $Socket immediately without blocking the accept loop;
  each connection performs its handshake when first read or written. At most
  $ServerConfig.max-pending-handshakes handshakes run at the same time; for excess
  connections either the connection itself, or an older one that hasn't sent its
  `ClientHello` yet is closed.
*/
class ServerSocket implements tcp.ServerSocket:
  tcp-server-socket_/tcp.ServerSocket
  config_/ServerConfig
  closed_/bool := false

  constructor .tcp-server-socket_ .config_:

  local-address -> net.SocketAddress:
    return tcp-server-socket_.local-address

  accept -> Socket?:
    while not closed_:
      raw/tcp.Socket? := null
      catch --unwind=(: not closed_):
        raw = tcp-server-socket_.accept
      if closed_: return null
      if raw:
        return Socket.with-handshake raw (:: | sock allow-empty-eof |
          ServerHandshake_.perform sock config_ --allow-empty-eof=allow-empty-eof
        )
    return null

  close -> none:
    if closed_: return
    closed_ = true
    tcp-server-socket_.close

class ServerHandshake_:
  static perform
      raw-socket/tcp.Socket
      config/ServerConfig
      --allow-empty-eof/bool=false -> HandshakeSession?:
    pending := config.try-begin-handshake_ raw-socket
    if not pending:
      // Over the pending-handshake budget: shed the connection without
      // allocating any handshake state.
      catch: raw-socket.close
      if allow-empty-eof: return null
      throw "TOO_MANY_PENDING_HANDSHAKES"
    try:
      catch --unwind=(: not pending.is-shed):
        return perform_ raw-socket config pending --allow-empty-eof=allow-empty-eof
      // Shed while waiting for the client.
      if allow-empty-eof: return null
      throw "TOO_MANY_PENDING_HANDSHAKES"
    finally:
      config.end-handshake_ pending

  static perform_
      raw-socket/tcp.Socket
      config/ServerConfig
      pending/PendingHandshake_
      --allow-empty-eof/bool -> HandshakeSession?:
    fallback-suite := config.cipher-suites.first as CipherSuite
    record-reader := RecordReader raw-socket.in fallback-suite --require-close-notify=config.require-close-notify
    record-writer := RecordWriter raw-socket.out fallback-suite
    key-schedule/KeySchedule? := null

    shared-secret/ByteArray? := null
    early-secret/ByteArray? := null
    hs-secrets/HandshakeSecrets? := null
    app-secrets/ApplicationSecrets? := null
    resumed-psk/ByteArray? := null
    res-master/ByteArray? := null
    res-psk/ByteArray? := null
    single-use-eph/EcKeyPair? := null
    open-collector/TranscriptCollector_? := null

    try:
      return with-timeout config.handshake-timeout:
        if not raw-socket.in.try-ensure-buffered 1:
          if allow-empty-eof: return null
          throw io.Reader.UNEXPECTED-END-OF-READER

        collector := TranscriptCollector_ config.cipher-suites
        open-collector = collector
        criteria := ClientHelloCriteria
            --configured-suites=config.cipher-suites
            --configured-alpn=config.alpn-protocols
            --expected-sig-scheme=config.certificate.signature-scheme
            --min-ticket-size=TicketSealer.min-ticket-size
            --max-ticket-size=TicketSealer.max-ticket-size
            --snapshot-truncation-hashes=(:: collector.snapshot-all)

        hs-reader := HandshakeReader
            (:: record-reader.read-plaintext-handshake-chunk)
            --transcript-sink=(:: | b from to | collector.add b from to)

        ch1/ParsedClientHello? := null
        catch --unwind=(: hs-reader.processed != 0 or not record-reader.is-peer-closed):
          ch1 = parse-client-hello hs-reader criteria
        if not ch1:
          // The client closed the connection properly without starting a handshake.
          if allow-empty-eof: return null
          throw io.Reader.UNEXPECTED-END-OF-READER
        if hs-reader.has-buffered-chunk or record-reader.has-buffered-plaintext-handshake:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Trailing data after ClientHello")

        validate-client-hello-common_ ch1
        selected-alpn := negotiate-alpn_ ch1 config.alpn-protocols
        suite := ch1.matched-suite
        key-schedule = KeySchedule.from-hasher suite (collector.take-hasher suite.hash-size)
        if suite.id != fallback-suite.id:
          record-reader = RecordReader raw-socket.in suite --require-close-notify=config.require-close-notify
          record-writer = RecordWriter raw-socket.out suite

        did-hrr := false
        ch := ch1
        if ch1.p384-key-share == null:
          did-hrr = true
          hrr := build-hello-retry-request
              --legacy-session-id=ch1.legacy-session-id
              --cipher-suite-id=suite.id
          key-schedule.replace-for-hello-retry-request
          key-schedule.add-transcript hrr
          record-writer.write-plaintext-handshake hrr
          record-writer.write-change-cipher-spec
          record-reader.allow-ccs = true

          ks-ref := key-schedule
          criteria2 := ClientHelloCriteria
              --configured-suites=[suite]
              --configured-alpn=config.alpn-protocols
              --expected-sig-scheme=config.certificate.signature-scheme
              --min-ticket-size=TicketSealer.min-ticket-size
              --max-ticket-size=TicketSealer.max-ticket-size
              --snapshot-truncation-hashes=(:: {suite.hash-size: ks-ref.transcript-hash})

          hs-reader2 := HandshakeReader
              (:: record-reader.read-plaintext-handshake-chunk)
              --transcript-sink=(:: | b from to | ks-ref.add-transcript b from to)

          ch2 := parse-client-hello hs-reader2 criteria2
          if hs-reader2.has-buffered-chunk or record-reader.has-buffered-plaintext-handshake:
            throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Trailing data after ClientHello2")

          validate-client-hello-common_ ch2
          if ch2.legacy-session-id != ch1.legacy-session-id:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "ClientHello2 session ID mismatch")
          if ch2.cipher-suites-digest != ch1.cipher-suites-digest or ch2.matched-suite.id != suite.id:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "ClientHello2 cipher_suites mismatch")
          if ch2.has-alpn-ext != ch1.has-alpn-ext or ch2.alpn-digest != ch1.alpn-digest:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "ClientHello2 ALPN mismatch")
          if ch2.has-sni-ext != ch1.has-sni-ext or ch2.server-name != ch1.server-name:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "ClientHello2 server_name mismatch")
          if ch2.has-cookie-ext:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "ClientHello2 contains unsolicited cookie")
          if ch2.p384-key-share == null or ch2.key-share-count != 1:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "ClientHello2 must contain only the requested secp384r1 key_share")
          ch = ch2
        else:
          record-reader.allow-ccs = true

        pending.is-waiting-for-client = false

        // Check stateless PSK resumption (psk_dhe_ke only).
        selected-psk-index/int? := null
        if config.enable-resumption and ch.supports-psk-dhe-ke and not ch.psk-candidates.is-empty:
          trunc-hash := ch.truncated-hashes.get suite.hash-size
          ticket-binding := TicketSealer.binding --server-name=ch.server-name --alpn=selected-alpn
          if trunc-hash:
            ch.psk-candidates.do: | item |
              cand := item as PskCandidate
              if selected-psk-index == null:
                opened := config.ticket-sealer_.open cand.identity
                    --max-lifetime=config.ticket-lifetime
                    --binding=ticket-binding
                if opened and opened.cipher-suite-id == suite.id and opened.resumption-psk.size == suite.hash-size:
                  early := key-schedule.derive-early-secret --psk=opened.resumption-psk
                  binder-key := key-schedule.derive-binder-key early
                  expected-binder := key-schedule.compute-finished-verify-data
                      --base-key=binder-key
                      --transcript-hash=(trunc-hash as ByteArray)
                  binder-key.fill 0
                  early.fill 0
                  if not constant-time-equals expected-binder cand.binder:
                    opened.resumption-psk.fill 0
                    throw (TlsAlertException.fatal ALERT-DECRYPT-ERROR "Invalid PSK binder")
                  resumed-psk = opened.resumption-psk
                  selected-psk-index = cand.index
                else if opened:
                  opened.resumption-psk.fill 0

        is-resumed := resumed-psk != null
        if not is-resumed:
          if not ch.has-signature-algorithms-ext:
            throw (TlsAlertException.fatal ALERT-MISSING-EXTENSION "Missing signature_algorithms extension")
          if not ch.supports-cert-sig-scheme:
            throw (TlsAlertException.fatal ALERT-HANDSHAKE-FAILURE "Client does not support server signature scheme")

        // Serialize asymmetric P-384 operations to bound transient mbedTLS C heap.
        server-point/ByteArray := #[]
        config.handshake-semaphore_.down
        try:
          eph := config.acquire-ephemeral-key-pair
          if not config.is-ephemeral-cached:
            single-use-eph = eph
          shared-secret = compute-ecdh-shared-secret GROUP-SECP384R1 eph.private-key ch.p384-key-share
          server-point = encode-ecdh-key-share GROUP-SECP384R1 eph
        finally:
          critical-do --no-respect-deadline:
            config.handshake-semaphore_.up

        sh := build-server-hello
            --random=(crypto.random --size=32)
            --legacy-session-id=ch.legacy-session-id
            --cipher-suite-id=suite.id
            --p384-key-share=server-point
            --selected-psk-identity=selected-psk-index
        key-schedule.add-transcript sh
        record-writer.write-plaintext-handshake sh
        if not did-hrr:
          record-writer.write-change-cipher-spec

        early-secret = key-schedule.derive-early-secret --psk=resumed-psk
        hs-secrets = key-schedule.derive-handshake-secrets
            --early-secret=early-secret
            --shared-secret=shared-secret
            --server-hello-transcript-hash=key-schedule.transcript-hash

        record-writer.set-write-keys (TrafficKeys.from-secret suite hs-secrets.server-traffic-secret)
        record-reader.set-read-keys (TrafficKeys.from-secret suite hs-secrets.client-traffic-secret)
        record-reader.allow-plaintext-alerts = true

        rsl-for-ee/int? := null
        if ch.record-size-limit:
          record-writer.apply-peer-record-size-limit ch.record-size-limit
          record-reader.set-local-record-size-limit config.record-size-limit
          rsl-for-ee = config.record-size-limit

        ee := build-encrypted-extensions
            --selected-alpn=selected-alpn
            --record-size-limit=rsl-for-ee
            --echo-empty-sni=(ch.server-name != null)
        key-schedule.add-transcript ee
        record-writer.write-handshake-flight ee

        if not is-resumed:
          write-certificate-message
              --certificates=config.certificate.certificates
              --key-schedule=key-schedule
              --record-writer=record-writer

          cert-hash := key-schedule.transcript-hash
          sig/ByteArray := #[]
          config.handshake-semaphore_.down
          try:
            sig = config.certificate.sign-certificate-verify cert-hash
          finally:
            critical-do --no-respect-deadline:
              config.handshake-semaphore_.up
          cv := build-certificate-verify
              --signature-scheme=config.certificate.signature-scheme
              --signature=sig
          key-schedule.add-transcript cv
          record-writer.write-handshake-flight cv

        server-verify := key-schedule.compute-finished-verify-data
            --base-key=hs-secrets.server-traffic-secret
            --transcript-hash=key-schedule.transcript-hash
        s-fin := build-finished server-verify
        key-schedule.add-transcript s-fin
        record-writer.write-handshake-flight s-fin
        record-writer.flush-handshake-flight

        app-secrets = key-schedule.derive-application-secrets
            --handshake-secret=hs-secrets.handshake-secret
            --server-finished-transcript-hash=key-schedule.transcript-hash

        // Switch server write keys to application traffic secret before reading client Finished.
        record-writer.set-write-keys (TrafficKeys.from-secret suite app-secrets.server-traffic-secret)

        // Read client Finished under client_handshake_traffic_secret (supporting fragmented records).
        pre-client-fin-hash := key-schedule.transcript-hash
        fin-reader := HandshakeReader
            (:: record-reader.read-encrypted-handshake-slice)
            --transcript-sink=(:: | b from to | key-schedule.add-transcript b from to)
        fin-hdr := parse-handshake-header fin-reader --expected-type=HS-FINISHED --max-len=suite.hash-size
        if fin-hdr.body-len != suite.hash-size:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid client Finished body length")
        client-verify/ByteArray := #[]
        fin-err := catch --unwind=(: it != io.Reader.UNEXPECTED-END-OF-READER):
          client-verify = fin-reader.read-bytes suite.hash-size
        if fin-err:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated client Finished")
        fin-reader.sync-transcript
        if fin-reader.has-buffered-chunk or record-reader.has-buffered-encrypted-handshake:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Trailing handshake bytes after client Finished")

        expected-client-verify := key-schedule.compute-finished-verify-data
            --base-key=hs-secrets.client-traffic-secret
            --transcript-hash=pre-client-fin-hash
        if not constant-time-equals expected-client-verify client-verify:
          throw (TlsAlertException.fatal ALERT-DECRYPT-ERROR "Client Finished verify_data mismatch")

        record-reader.allow-ccs = false
        record-reader.allow-plaintext-alerts = false
        record-reader.set-read-keys (TrafficKeys.from-secret suite app-secrets.client-traffic-secret)

        // Issue one stateless NewSessionTicket if client supports psk_dhe_ke.
        if config.enable-resumption and ch.supports-psk-dhe-ke:
          res-master = key-schedule.derive-resumption-master-secret
              --master-secret=app-secrets.master-secret
              --client-finished-transcript-hash=key-schedule.transcript-hash
          ticket-nonce := crypto.random --size=8
          res-psk = key-schedule.derive-resumption-psk
              --resumption-master-secret=res-master
              --ticket-nonce=ticket-nonce
          opaque-ticket := config.ticket-sealer_.seal
              --cipher-suite-id=suite.id
              --resumption-psk=res-psk
              --rotation-interval=config.ticket-lifetime
              --binding=(TicketSealer.binding --server-name=ch.server-name --alpn=selected-alpn)
          age-add := BIG-ENDIAN.uint32 (crypto.random --size=4) 0
          nst := build-new-session-ticket
              --lifetime-seconds=config.ticket-lifetime.in-s
              --age-add=age-add
              --nonce=ticket-nonce
              --ticket=opaque-ticket
          record-writer.write-encrypted nst --content-type=RECORD-TYPE-HANDSHAKE

        key-schedule.drop-transcript
        return HandshakeSession
            --suite=suite
            --record-reader=record-reader
            --record-writer=record-writer
            --key-schedule=key-schedule
            --read-secret=app-secrets.client-traffic-secret
            --write-secret=app-secrets.server-traffic-secret
            --alpn-protocol=selected-alpn
            --server-name=ch.server-name
            --session-resumed=is-resumed
    finally: | is-exception exception |
      if single-use-eph: single-use-eph.private-key.der.fill 0
      if shared-secret: shared-secret.fill 0
      if early-secret: early-secret.fill 0
      if hs-secrets: hs-secrets.clear
      if resumed-psk: resumed-psk.fill 0
      if res-master: res-master.fill 0
      if res-psk: res-psk.fill 0
      if open-collector: open-collector.close
      if key-schedule: key-schedule.drop-transcript
      if is-exception:
        // Traffic secrets were never handed to a socket: wipe all of them.
        if app-secrets: app-secrets.clear
      else if app-secrets:
        app-secrets.master-secret.fill 0
      if is-exception:
        exc := exception.value
        if exc is TlsAlertException:
          alert := exc as TlsAlertException
          if not alert.from-peer:
            write-alert-best-effort record-writer ALERT-LEVEL-FATAL alert.description
        else if exc == DEADLINE-EXCEEDED-ERROR:
          write-alert-best-effort record-writer ALERT-LEVEL-FATAL ALERT-HANDSHAKE-FAILURE
        record-writer.close
        record-reader.close

  static validate-client-hello-common_ ch/ParsedClientHello -> none:
    if not ch.has-supported-versions-ext or not ch.supports-tls13:
      throw (TlsAlertException.fatal ALERT-PROTOCOL-VERSION "TLS 1.3 required")
    if not ch.has-supported-groups-ext:
      throw (TlsAlertException.fatal ALERT-MISSING-EXTENSION "Missing supported_groups extension")
    if not ch.has-key-share-ext:
      throw (TlsAlertException.fatal ALERT-MISSING-EXTENSION "Missing key_share extension")
    if ch.has-cookie-ext:
      // This server never sends a cookie in HelloRetryRequest.
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Unsolicited cookie extension")
    if ch.has-psk-ext and not ch.has-psk-modes-ext:
      throw (TlsAlertException.fatal ALERT-MISSING-EXTENSION "pre_shared_key requires psk_key_exchange_modes")
    if ch.matched-suite == null:
      throw (TlsAlertException.fatal ALERT-HANDSHAKE-FAILURE "No mutually supported cipher suite")
    if not ch.supports-p384-group:
      throw (TlsAlertException.fatal ALERT-HANDSHAKE-FAILURE "secp384r1 not offered in supported_groups")

  static negotiate-alpn_ ch/ParsedClientHello server-protocols/List -> string?:
    if not ch.has-alpn-ext or server-protocols.is-empty:
      return null
    if ch.matched-alpn:
      return ch.matched-alpn
    throw (TlsAlertException.fatal ALERT-NO-APPLICATION-PROTOCOL "No matching ALPN protocol")
