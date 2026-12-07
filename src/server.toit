// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.ec show EcKey EcKeyPair
import io show BIG-ENDIAN
import monitor
import net
import net.tcp

import .alert
import .certificate
import .cipher-suite
import .constant-time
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
  /** Lifetime advertised and enforced for issued session tickets. */
  ticket-lifetime/Duration
  /** Maximum inner plaintext size advertised via `record_size_limit` when solicited. */
  record-size-limit/int
  /** Optional TTL to reuse the server's ephemeral `secp384r1` key share across connections. */
  ephemeral-key-ttl/Duration?
  /** Maximum number of concurrent P-384 asymmetric handshakes (bounds transient C scratch heap). */
  max-concurrent-handshakes/int

  handshake-semaphore_/monitor.Semaphore
  ticket-sealer_/TicketSealer
  cached-eph-key_/EcKeyPair? := null
  cached-eph-expires-ms_/int := 0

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
      --ticket-key/ByteArray?=null:
    if cipher-suites.is-empty:
      throw "INVALID_ARGUMENT: cipher-suites must not be empty"
    if max-concurrent-handshakes < 1:
      throw "INVALID_ARGUMENT: max-concurrent-handshakes must be >= 1"
    if record-size-limit < 64 or record-size-limit > MAX-PLAINTEXT-SIZE + 1:
      throw "INVALID_ARGUMENT: record-size-limit out of range"
    handshake-semaphore_ = monitor.Semaphore --count=max-concurrent-handshakes
    ticket-sealer_ = TicketSealer ticket-key

  /**
  Returns an ephemeral `secp384r1` key pair (must be called under $handshake-semaphore_).
  */
  acquire-ephemeral-key-pair -> EcKeyPair:
    if ephemeral-key-ttl:
      now := Time.now.ms-since-epoch
      if cached-eph-key_ and now < cached-eph-expires-ms_:
        return cached-eph-key_
      kp := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
      cached-eph-key_ = kp
      cached-eph-expires-ms_ = now + ephemeral-key-ttl.in-ms
      return kp
    return EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1

  /** Opens a sealed ticket for tests or inspection; returns `null` if invalid/expired. */
  open-ticket ticket/ByteArray -> OpenedTicket?:
    return ticket-sealer_.open ticket --max-lifetime=ticket-lifetime

/**
TLS 1.3 `net.tcp.ServerSocket` wrapper suitable for `http.Server.listen`.

`accept` returns a lazy $Socket immediately without blocking the accept loop;
each connection performs its handshake when first read or written.
*/
class ServerSocket implements tcp.ServerSocket:
  tcp-server-socket_/tcp.ServerSocket
  config_/ServerConfig

  constructor .tcp-server-socket_ .config_:

  local-address -> net.SocketAddress:
    return tcp-server-socket_.local-address

  accept -> Socket?:
    raw := tcp-server-socket_.accept
    if not raw: return null
    return Socket.with-handshake raw (:: | sock | ServerHandshake_.perform sock config_)

  close -> none:
    tcp-server-socket_.close

class ServerHandshake_:
  static perform raw-socket/tcp.Socket config/ServerConfig -> HandshakeSession?:
    suite := config.cipher-suites.first as CipherSuite
    record-reader := RecordReader raw-socket.in suite
    record-writer := RecordWriter raw-socket.out suite
    key-schedule := KeySchedule suite

    try:
      return with-timeout config.handshake-timeout:
        if not raw-socket.in.try-ensure-buffered 1:
          return null

        stream := HandshakeStreamReader (:: record-reader.read-plaintext-handshake-chunk) --key-schedule=key-schedule
        ch1 := parse-client-hello stream key-schedule
        if stream.has-unread-in-chunk or record-reader.has-buffered-plaintext-handshake:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Trailing data after ClientHello")

        validate-client-hello-common_ ch1 suite

        selected-alpn := negotiate-alpn_ ch1 config.alpn-protocols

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

          stream2 := HandshakeStreamReader (:: record-reader.read-plaintext-handshake-chunk) --key-schedule=key-schedule
          ch2 := parse-client-hello stream2 key-schedule
          if stream2.has-unread-in-chunk or record-reader.has-buffered-plaintext-handshake:
            throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Trailing data after ClientHello2")

          validate-client-hello-common_ ch2 suite
          if ch2.legacy-session-id != ch1.legacy-session-id:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "ClientHello2 session ID mismatch")
          if ch2.p384-key-share == null:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Missing secp384r1 key_share after HelloRetryRequest")
          ch = ch2
        else:
          record-reader.allow-ccs = true

        // Check stateless PSK resumption (psk_dhe_ke only).
        resumed-psk/ByteArray? := null
        selected-psk-index/int? := null
        if config.enable-resumption and (ch.psk-modes.contains PSK-DHE-KE) and not ch.psk-identities.is-empty:
          for i := 0; i < ch.psk-identities.size; i++:
            offered := ch.psk-identities[i] as PskOfferedIdentity
            opened := config.ticket-sealer_.open offered.identity --max-lifetime=config.ticket-lifetime
            if opened and opened.cipher-suite-id == suite.id and opened.resumption-psk.size == suite.hash-size:
              early := key-schedule.derive-early-secret --psk=opened.resumption-psk
              binder-key := key-schedule.derive-binder-key early
              expected-binder := key-schedule.compute-finished-verify-data
                  --base-key=binder-key
                  --transcript-hash=ch.truncated-transcript-hash
              offered-binder := ch.psk-binders[i] as ByteArray
              if not constant-time-equals expected-binder offered-binder:
                throw (TlsAlertException.fatal ALERT-DECRYPT-ERROR "Invalid PSK binder")
              resumed-psk = opened.resumption-psk
              selected-psk-index = i
              break

        is-resumed := resumed-psk != null
        if not is-resumed:
          if not ch.signature-algorithms.contains config.certificate.signature-scheme:
            throw (TlsAlertException.fatal ALERT-HANDSHAKE-FAILURE "Client does not support server signature scheme")

        hs-secrets/HandshakeSecrets? := null

        // Serialize asymmetric P-384 operations to bound transient mbedTLS C heap.
        config.handshake-semaphore_.down
        try:
          eph := config.acquire-ephemeral-key-pair
          shared-secret := compute-p384-shared-secret eph.private-key ch.p384-key-share
          server-point := encode-p384-key-share eph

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

          early-secret := key-schedule.derive-early-secret --psk=resumed-psk
          hs-secrets = key-schedule.derive-handshake-secrets
              --early-secret=early-secret
              --shared-secret=shared-secret
              --server-hello-transcript-hash=key-schedule.transcript-hash

          record-writer.set-write-keys (TrafficKeys.from-secret suite hs-secrets.server-traffic-secret)
          record-reader.set-read-keys (TrafficKeys.from-secret suite hs-secrets.client-traffic-secret)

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
          record-writer.write-encrypted ee --content-type=RECORD-TYPE-HANDSHAKE

          if not is-resumed:
            write-certificate-message
                --certificates=config.certificate.certificates
                --key-schedule=key-schedule
                --record-writer=record-writer

            sig := config.certificate.sign-certificate-verify key-schedule.transcript-hash
            cv := build-certificate-verify
                --signature-scheme=config.certificate.signature-scheme
                --signature=sig
            key-schedule.add-transcript cv
            record-writer.write-encrypted cv --content-type=RECORD-TYPE-HANDSHAKE
        finally:
          critical-do --no-respect-deadline:
            config.handshake-semaphore_.up

        server-verify := key-schedule.compute-finished-verify-data
            --base-key=hs-secrets.server-traffic-secret
            --transcript-hash=key-schedule.transcript-hash
        s-fin := build-finished server-verify
        key-schedule.add-transcript s-fin
        record-writer.write-encrypted s-fin --content-type=RECORD-TYPE-HANDSHAKE

        app-secrets := key-schedule.derive-application-secrets
            --handshake-secret=hs-secrets.handshake-secret
            --server-finished-transcript-hash=key-schedule.transcript-hash

        // Switch server write keys to application traffic secret before reading client Finished.
        record-writer.set-write-keys (TrafficKeys.from-secret suite app-secrets.server-traffic-secret)

        // Read client Finished under client_handshake_traffic_secret.
        client-fin-rec := record-reader.read-encrypted
        if not client-fin-rec:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "EOF waiting for client Finished")
        if client-fin-rec.content-type != RECORD-TYPE-HANDSHAKE:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected client Finished handshake record")
        client-fin-bytes := client-fin-rec.read-all
        if client-fin-bytes.size != 4 + suite.hash-size:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid client Finished message size")
        if client-fin-bytes[0] != HS-FINISHED:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected client Finished, got $client-fin-bytes[0]")
        fin-len := (client-fin-bytes[1] << 16) | (client-fin-bytes[2] << 8) | client-fin-bytes[3]
        if fin-len != suite.hash-size:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid client Finished body length")

        client-verify := client-fin-bytes[4..]
        expected-client-verify := key-schedule.compute-finished-verify-data
            --base-key=hs-secrets.client-traffic-secret
            --transcript-hash=key-schedule.transcript-hash
        if not constant-time-equals expected-client-verify client-verify:
          throw (TlsAlertException.fatal ALERT-DECRYPT-ERROR "Client Finished verify_data mismatch")

        key-schedule.add-transcript client-fin-bytes
        record-reader.allow-ccs = false
        record-reader.set-read-keys (TrafficKeys.from-secret suite app-secrets.client-traffic-secret)

        // Issue one stateless NewSessionTicket if client supports psk_dhe_ke.
        if config.enable-resumption and (ch.psk-modes.contains PSK-DHE-KE):
          res-master := key-schedule.derive-resumption-master-secret
              --master-secret=app-secrets.master-secret
              --client-finished-transcript-hash=key-schedule.transcript-hash
          ticket-nonce := crypto.random --size=8
          res-psk := key-schedule.derive-resumption-psk
              --resumption-master-secret=res-master
              --ticket-nonce=ticket-nonce
          opaque-ticket := config.ticket-sealer_.seal
              --cipher-suite-id=suite.id
              --resumption-psk=res-psk
          age-add := BIG-ENDIAN.uint32 (crypto.random --size=4) 0
          nst := build-new-session-ticket
              --lifetime-seconds=config.ticket-lifetime.in-s
              --age-add=age-add
              --nonce=ticket-nonce
              --ticket=opaque-ticket
          record-writer.write-encrypted nst --content-type=RECORD-TYPE-HANDSHAKE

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
      if is-exception:
        if exception is TlsAlertException:
          alert := exception as TlsAlertException
          if not alert.from-peer:
            catch: record-writer.write-alert ALERT-LEVEL-FATAL alert.description
        else if exception == DEADLINE-EXCEEDED-ERROR:
          catch: record-writer.write-alert ALERT-LEVEL-FATAL ALERT-HANDSHAKE-FAILURE
        record-writer.close
        record-reader.close

  static validate-client-hello-common_ ch/ParsedClientHello suite/CipherSuite -> none:
    if not ch.supported-versions.contains TLS-VERSION-13:
      throw (TlsAlertException.fatal ALERT-PROTOCOL-VERSION "TLS 1.3 required")
    if not ch.cipher-suites.contains suite.id:
      throw (TlsAlertException.fatal ALERT-HANDSHAKE-FAILURE "Required cipher suite $suite.name not offered")
    if not ch.supported-groups.contains GROUP-SECP384R1:
      throw (TlsAlertException.fatal ALERT-HANDSHAKE-FAILURE "secp384r1 not offered in supported_groups")

  static negotiate-alpn_ ch/ParsedClientHello server-protocols/List -> string?:
    if ch.alpn-protocols.is-empty or server-protocols.is-empty:
      return null
    server-protocols.do: | proto |
      if ch.alpn-protocols.contains proto:
        return proto as string
    throw (TlsAlertException.fatal ALERT-NO-APPLICATION-PROTOCOL "No matching ALPN protocol")
