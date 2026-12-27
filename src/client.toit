// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.ec show EcKeyPair
import io
import net.tcp

import .alert
import .cipher-suite
import .client-certificate show ClientCertificate
import .constant-time show constant-time-equals
import .constants
import .handshake-codec
import .key-schedule
import .record
import .socket
import .tls12-client show Tls12Config
import .trust-roots show WEB-PKI-TRUST-ANCHORS
import .x509 show TrustAnchor parse-ip-literal validate-spki-pins verify-certificate-chain

/** Default offered cipher suites for TLS 1.3 clients (AES-128-GCM fastest for Cloudflare/Web PKI, AES-256-GCM and ChaCha20 supported). */
DEFAULT-CLIENT-CIPHER-SUITES ::= [
  TLS-AES-128-GCM-SHA256,
  TLS-AES-256-GCM-SHA384,
  TLS-CHACHA20-POLY1305-SHA256,
]

/** Default offered ECDHE groups for TLS 1.3 clients (`secp256r1` primary for Web PKI, `secp384r1` and `secp521r1` via HRR or override). */
DEFAULT-CLIENT-GROUPS ::= [
  GROUP-SECP256R1,
  GROUP-SECP384R1,
  GROUP-SECP521R1,
]

/** Default signature algorithms advertised in `signature_algorithms` and `signature_algorithms_cert`. */
DEFAULT-CLIENT-SIGNATURE-ALGORITHMS ::= [
  SIGNATURE-ECDSA-SECP256R1-SHA256,
  SIGNATURE-ECDSA-SECP384R1-SHA384,
  SIGNATURE-ECDSA-SECP521R1-SHA512,
  SIGNATURE-RSA-PSS-RSAE-SHA256,
  SIGNATURE-RSA-PSS-RSAE-SHA384,
  SIGNATURE-RSA-PSS-RSAE-SHA512,
]

/**
Resumption ticket received from a TLS 1.3 server via post-handshake `NewSessionTicket`.
*/
class ClientSessionTicket:
  /** Target SNI/peer hostname this ticket is bound to. */
  server-name/string
  /** Negotiated cipher suite that issued the ticket. */
  suite/CipherSuite
  /** Opaque server ticket bytes (`<= 4096` B). */
  ticket/ByteArray
  /** Derived TLS 1.3 resumption PSK. */
  psk/ByteArray
  /** Server's `ticket_age_add` obfuscator. */
  ticket-age-add/int
  /** Lifetime advertised by server in seconds. */
  lifetime-s/int
  /** Monotonic microsecond timestamp when received. */
  received-monotonic-us/int

  constructor
      --.server-name
      --.suite
      --.ticket
      --.psk
      --.ticket-age-add
      --lifetime-s/int
      --.received-monotonic-us=Time.monotonic-us:
    this.lifetime-s = max 0 (min lifetime-s MAX-SESSION-TICKET-LIFETIME-S)

  /** Whether this ticket has not exceeded its server-advertised lifetime. */
  is-valid -> bool:
    if lifetime-s <= 0 or psk.is-empty or ticket.is-empty: return false
    elapsed-us := Time.monotonic-us - received-monotonic-us
    return elapsed-us >= 0 and elapsed-us < lifetime-s * 1_000_000

  /** Computes `obfuscated_ticket_age` per RFC 8446 Section 4.2.11.1. */
  obfuscated-ticket-age -> int:
    elapsed-ms := max 0 ((Time.monotonic-us - received-monotonic-us) / 1000)
    return (elapsed-ms + ticket-age-add) & 0xffffffff

  /** Zeroes sensitive PSK material. */
  clear -> none:
    psk.fill 0

/**
Configuration for TLS 1.3 client connections ($Socket.client).
*/
class ClientConfig:
  /** Ordered list of offered TLS 1.3 $CipherSuite instances. */
  cipher-suites/List
  /** Ordered list of supported ECDHE `NamedGroup` IDs (`preferred-groups[0]` is sent in `ClientHello1`). */
  preferred-groups/List
  /** Ordered list of offered TLS 1.3 `SignatureScheme` IDs. */
  signature-algorithms/List
  /** Offered ALPN protocol names (e.g. `["http/1.1"]`). */
  alpn-protocols/List
  /** List of $TrustAnchor objects used to verify server chains. */
  trust-roots/List
  /**
  Optional list of 32-byte SHA-256 digests of DER `SubjectPublicKeyInfo`s.

  If `--spki-pins` is given without `--trust-roots`, the trust roots default to
    the empty list and the pins *alone* authenticate the server ("pins only"):
    the leaf, or a correctly signed CA certificate in the chain, must match a pin;
    no Web PKI anchor is required. Pass `--trust-roots=WEB-PKI-TRUST-ANCHORS`
    (or your own anchors) to require both an anchored chain and a pin match
    anywhere in the verified chain or the matched anchor.
  */
  spki-pins/List
  /** Maximum total duration allowed for the handshake. */
  handshake-timeout/Duration
  /** RFC 8449 `record_size_limit` advertised to the server (`null` when disabled via `--record-size-limit=0`). */
  record-size-limit/int?
  /** Maximum total bytes accepted in the server `Certificate` message. */
  max-certificate-chain-size/int
  /** Optional $ClientSessionTicket offered for `psk_dhe_ke` resumption. */
  session-ticket/ClientSessionTicket?
  /** Optional callback receiving newly issued $ClientSessionTicket instances. */
  on-session-ticket/Lambda?
  /** Whether to validate certificate `validity` timestamps against system time. */
  verify-time/bool
  /**
  Whether to permit connections when `--verify-time=true` and the system clock is unsynchronized
  (still rejects certificates expired before the minimum valid epoch).
  */
  allow-unsynced-clock/bool
  /** Whether to enforce RFC 6125 hostname/IP SAN matching against `--server-name`. */
  verify-hostname/bool
  /** Whether peer TCP EOF without `close_notify` raises `io.Reader.UNEXPECTED-END-OF-READER`. */
  require-close-notify/bool
  /**
  Whether to also offer RFC 6066 `max_fragment_length` (sized from
    $record-size-limit) when $record-size-limit is between 512 and 4096.

  Peers that ignore RFC 8449 `record_size_limit` (for example OpenSSL) may still
    honour it, which caps inbound records and therefore per-connection RAM.
  */
  offer-max-fragment-length/bool
  /**
  Configuration of the TLS 1.2 fallback, or `null` if only TLS 1.3 is accepted.

  TLS 1.3 is always preferred; a server that supports TLS 1.3 can't be
    downgraded (RFC 8446 Section 4.1.3).
  */
  tls12/Tls12Config?
  /**
  Certificate and key to authenticate the client with if the server asks for
    one (mutual TLS), or `null` to send no certificate.
  */
  client-certificate/ClientCertificate?

  constructor
      --.cipher-suites=DEFAULT-CLIENT-CIPHER-SUITES
      --.preferred-groups=DEFAULT-CLIENT-GROUPS
      --.signature-algorithms=DEFAULT-CLIENT-SIGNATURE-ALGORITHMS
      --.alpn-protocols=[]
      --trust-roots/List?=null
      --.spki-pins=[]
      --.handshake-timeout=(Duration --s=10)
      --record-size-limit/int?=2048
      --.max-certificate-chain-size=16384
      --.session-ticket=null
      --.on-session-ticket=null
      --.verify-time=true
      --.allow-unsynced-clock=false
      --.verify-hostname=true
      --.require-close-notify=false
      --.offer-max-fragment-length=true
      --tls12/bool=true
      --tls12-config/Tls12Config?=null
      --.client-certificate=null:
    if cipher-suites.is-empty:
      throw "INVALID_ARGUMENT: cipher-suites must not be empty"
    cipher-suites.do:
      if it is not CipherSuite: throw "INVALID_ARGUMENT: cipher-suites must contain CipherSuite objects"
    if preferred-groups.is-empty:
      throw "INVALID_ARGUMENT: preferred-groups must not be empty"
    preferred-groups.do:
      if not SUPPORTED-GROUPS.contains it: throw "INVALID_ARGUMENT: unsupported group $it"
    if signature-algorithms.is-empty:
      throw "INVALID_ARGUMENT: signature-algorithms must not be empty"
    signature-algorithms.do:
      if not SUPPORTED-SIGNATURE-SCHEMES.contains it: throw "INVALID_ARGUMENT: unsupported signature scheme $it"
    alpn-protocols.do: | proto |
      if proto is not string: throw "INVALID_ARGUMENT: alpn-protocols must contain strings"
      size := (proto as string).size
      if size < 1 or size > MAX-ALPN-PROTO-LEN:
        throw "INVALID_ARGUMENT: ALPN protocol names must be 1..255 bytes"
    validate-spki-pins spki-pins
    if record-size-limit == null or record-size-limit == 0:
      this.record-size-limit = null
    else if record-size-limit < 64 or record-size-limit > MAX-PLAINTEXT-SIZE:
      throw "INVALID_ARGUMENT: record-size-limit must be 0 (disabled) or in [64, 16384]"
    else:
      this.record-size-limit = record-size-limit
    if trust-roots == null:
      this.trust-roots = spki-pins.is-empty ? WEB-PKI-TRUST-ANCHORS : []
    else:
      this.trust-roots = trust-roots
    // With `--no-tls12` the compiler can drop the TLS 1.2 code.
    if not tls12:
      if tls12-config: throw "INVALID_ARGUMENT: tls12-config given with --no-tls12"
      this.tls12 = null
    else:
      this.tls12 = tls12-config or Tls12Config

  /**
  RFC 6066 `max_fragment_length` code offered in the `ClientHello`, or `null`.

  The code selects the largest power of two (512..4096) that does not exceed
    $record-size-limit.
  */
  max-fragment-length-code -> int?:
    limit := record-size-limit
    if not offer-max-fragment-length or limit == null or limit < 512 or limit > 4096: return null
    code := 1
    while code < 4 and (1 << (9 + code)) <= limit: code++
    return code

class ClientHandshake_:
  static perform
      raw-socket/tcp.Socket
      server-name/string
      config/ClientConfig -> HandshakeSession:
    fallback-suite := config.cipher-suites.first as CipherSuite
    record-reader := RecordReader raw-socket.in fallback-suite --require-close-notify=config.require-close-notify
    record-writer := RecordWriter raw-socket.out fallback-suite
        --max-plaintext-size=(config.record-size-limit ? (config.record-size-limit - 1) : DEFAULT-WRITE-RECORD-SIZE)

    key-schedule/KeySchedule? := null
    shared-secret/ByteArray? := null
    early-secret/ByteArray? := null
    hs-secrets/HandshakeSecrets? := null
    app-secrets/ApplicationSecrets? := null
    res-master/ByteArray? := null
    eph/EcKeyPair? := null
    mfl-code := config.max-fragment-length-code
    collector/TranscriptCollector_? := null

    try:
      return with-timeout config.handshake-timeout:
        client-random := crypto.random --size=32
        legacy-session-id := crypto.random --size=32

        offered-group := config.preferred-groups.first as int
        eph = generate-ecdh-key-pair offered-group
        sni-host := sni-host-name_ server-name

        offered-ticket/ClientSessionTicket? := select-ticket_ config server-name
        tls12 := config.tls12
        transcript-suites := tls12 ? config.cipher-suites + tls12.aead-suites : config.cipher-suites
        collector = TranscriptCollector_ transcript-suites
        offered-signature-algorithms := config.signature-algorithms
        tls12-suite-ids/List? := null
        if tls12:
          tls12-suite-ids = tls12.cipher-suite-ids
          offered-signature-algorithms = config.signature-algorithms.copy
          tls12.signature-algorithms.do:
            if not offered-signature-algorithms.contains it: offered-signature-algorithms.add it
        initial-group := offered-group

        hello1 := ClientHelloBuilder
        hello1.random = client-random
        hello1.legacy-session-id = legacy-session-id
        hello1.cipher-suites = config.cipher-suites
        hello1.server-name = sni-host
        hello1.alpn-protocols = config.alpn-protocols
        hello1.supported-groups = config.preferred-groups
        hello1.offered-group = offered-group
        hello1.key-share = encode-ecdh-key-share offered-group eph
        hello1.signature-algorithms = offered-signature-algorithms
        hello1.signature-algorithms-cert = SUPPORTED-CERTIFICATE-SIGNATURE-SCHEMES
        hello1.record-size-limit = config.record-size-limit
        hello1.max-fragment-length = mfl-code
        hello1.psk-identity = offered-ticket ? offered-ticket.ticket : null
        hello1.obfuscated-ticket-age = offered-ticket ? offered-ticket.obfuscated-ticket-age : 0
        hello1.psk-binder-len = offered-ticket ? offered-ticket.suite.hash-size : 0
        hello1.tls12-cipher-suite-ids = tls12-suite-ids
        ch1 := hello1.build

        if offered-ticket:
          ks-psk := KeySchedule offered-ticket.suite
          ks-psk.drop-transcript  // Only used to derive keys.
          early-secret = ks-psk.derive-early-secret --psk=offered-ticket.psk
          binder-key := ks-psk.derive-binder-key early-secret --external=false
          trunc-end := ch1.psk-truncation-end as int
          collector.add ch1.bytes 0 trunc-end
          trunc-hashes := collector.snapshot-all
          trunc-hash := trunc-hashes[offered-ticket.suite.hash-size] as ByteArray
          binder := ks-psk.compute-finished-verify-data --base-key=binder-key --transcript-hash=trunc-hash
          binder-key.fill 0
          ch1.bytes.replace (ch1.bytes.size - binder.size) binder
          collector.add ch1.bytes trunc-end ch1.bytes.size
        else:
          collector.add ch1.bytes 0 ch1.bytes.size

        record-writer.write-plaintext-handshake ch1.bytes
        record-reader.allow-ccs = true
        // A TLS 1.2 server may send warning alerts (like unrecognized_name)
        // before its ServerHello. TLS 1.3 treats all alerts as fatal again
        // once it is selected (RFC 8446 Section 6.2).
        record-reader.ignore-warning-alerts = tls12 != null
        sent-ccs := false

        sh1-transcript := io.Buffer
        hs-reader1 := HandshakeReader
            (:: record-reader.read-plaintext-handshake-chunk)
            --transcript-sink=(:: | b from to |
              if sh1-transcript.size + (to - from) > MAX-SERVER-HELLO-SIZE + 4:
                throw (TlsAlertException.fatal ALERT-DECODE-ERROR "ServerHello transcript overflow")
              sh1-transcript.write b from to
            )
        sh := parse-server-hello hs-reader1
            --allow-tls12=(tls12 != null)
            --offered-alpn=config.alpn-protocols
            --offered-sni=(sni-host != null)
            --offered-record-size-limit=(config.record-size-limit != null)
            --offered-max-fragment-length=mfl-code

        if sh.is-tls12:
          // The downgrade sentinel was already checked by $parse-server-hello.
          tls12-suite := tls12.find-suite sh.cipher-suite-id
          if not tls12-suite:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server selected unoffered cipher suite")
          if early-secret:
            early-secret.fill 0
            early-secret = null
          // The client's signature may need a different hash than the rest of the
          // handshake. That is only known once the server asks for a certificate.
          hasher := config.client-certificate
              ? collector.remove-hasher tls12-suite.aead.hash-size
              : collector.take-hasher tls12-suite.aead.hash-size
          key-schedule = KeySchedule.from-hasher tls12-suite.aead hasher
          sh1-bytes := sh1-transcript.bytes
          key-schedule.add-transcript sh1-bytes
          collector.add sh1-bytes 0 sh1-bytes.size
          record-reader.set-suite tls12-suite.aead
          record-writer.set-suite tls12-suite.aead
          handshake := tls12.start-client-handshake_ config sh
              --hs-reader=hs-reader1
              --record-reader=record-reader
              --record-writer=record-writer
          handshake.server-name = server-name
          handshake.offered-session-id = legacy-session-id
          handshake.client-random = client-random
          handshake.transcript = key-schedule
          handshake.other-transcripts = collector
          handshake.key-share-group = initial-group
          handshake.key-share = eph
          return handshake.run

        record-reader.ignore-warning-alerts = false
        if hs-reader1.has-buffered-chunk or record-reader.has-buffered-plaintext-handshake:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Trailing data after ServerHello")

        if sh.legacy-session-id != legacy-session-id:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "ServerHello legacy_session_id mismatch")

        suite := find-suite_ config.cipher-suites sh.cipher-suite-id
        if not suite:
          throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server selected unoffered cipher suite")

        key-schedule = KeySchedule.from-hasher suite (collector.take-hasher suite.hash-size)
        record-reader.set-suite suite
        record-writer.set-suite suite

        if sh.is-hrr:
          if sh.selected-psk-identity != null:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "HRR must not select pre_shared_key")
          hrr-group := sh.selected-group
          if hrr-group != null and not (config.preferred-groups.contains hrr-group):
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "HRR requested unsupported group")
          if hrr-group == null and sh.cookie == null:
            throw (TlsAlertException.fatal ALERT-MISSING-EXTENSION "HRR missing key_share and cookie")
          // RFC 8446 Section 4.2.8: illegal_parameter even if a cookie is present.
          if hrr-group != null and hrr-group == offered-group:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "HRR requested already-offered group")

          // Feed CH1 -> message_hash -> HRR into the active key-schedule.
          key-schedule.replace-for-hello-retry-request
          key-schedule.add-transcript sh1-transcript.bytes

          if hrr-group != null and hrr-group != offered-group:
            offered-group = hrr-group
            if eph: eph.private-key.der.fill 0
            eph = generate-ecdh-key-pair offered-group

          // Send middlebox ChangeCipherSpec once before ClientHello2 (RFC 8446 Appendix D.4).
          record-writer.write-change-cipher-spec
          sent-ccs = true

          reoffer-ticket/ClientSessionTicket? := (offered-ticket and offered-ticket.suite.id == suite.id)
              ? offered-ticket
              : null
          if not reoffer-ticket and early-secret:
            early-secret.fill 0
            early-secret = null

          hello2 := ClientHelloBuilder
          hello2.random = client-random
          hello2.legacy-session-id = legacy-session-id
          hello2.cipher-suites = config.cipher-suites
          hello2.server-name = sni-host
          hello2.alpn-protocols = config.alpn-protocols
          hello2.supported-groups = config.preferred-groups
          hello2.offered-group = offered-group
          hello2.key-share = encode-ecdh-key-share offered-group eph
          hello2.signature-algorithms = offered-signature-algorithms
          hello2.signature-algorithms-cert = SUPPORTED-CERTIFICATE-SIGNATURE-SCHEMES
          hello2.record-size-limit = config.record-size-limit
          hello2.max-fragment-length = mfl-code
          hello2.cookie = sh.cookie
          hello2.psk-identity = reoffer-ticket ? reoffer-ticket.ticket : null
          hello2.obfuscated-ticket-age = reoffer-ticket ? reoffer-ticket.obfuscated-ticket-age : 0
          hello2.psk-binder-len = reoffer-ticket ? suite.hash-size : 0
          hello2.tls12-cipher-suite-ids = tls12-suite-ids
          ch2 := hello2.build

          if reoffer-ticket:
            binder-key := key-schedule.derive-binder-key early-secret --external=false
            trunc-end := ch2.psk-truncation-end as int
            key-schedule.add-transcript ch2.bytes 0 trunc-end
            trunc-hash := key-schedule.transcript-hash
            binder := key-schedule.compute-finished-verify-data --base-key=binder-key --transcript-hash=trunc-hash
            binder-key.fill 0
            ch2.bytes.replace (ch2.bytes.size - binder.size) binder
            key-schedule.add-transcript ch2.bytes trunc-end ch2.bytes.size
          else:
            key-schedule.add-transcript ch2.bytes 0 ch2.bytes.size

          record-writer.write-plaintext-handshake ch2.bytes

          sh2-transcript := io.Buffer
          hs-reader2 := HandshakeReader
              (:: record-reader.read-plaintext-handshake-chunk)
              --transcript-sink=(:: | b from to |
                if sh2-transcript.size + (to - from) > MAX-SERVER-HELLO-SIZE + 4:
                  throw (TlsAlertException.fatal ALERT-DECODE-ERROR "ServerHello2 transcript overflow")
                sh2-transcript.write b from to
              )
          sh = parse-server-hello hs-reader2
          if hs-reader2.has-buffered-chunk or record-reader.has-buffered-plaintext-handshake:
            throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Trailing data after ServerHello2")
          if sh.is-hrr:
            throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Received second HelloRetryRequest")
          if sh.legacy-session-id != legacy-session-id or sh.cipher-suite-id != suite.id:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "ServerHello2 mismatch after HRR")
          key-schedule.add-transcript sh2-transcript.bytes
        else:
          key-schedule.add-transcript sh1-transcript.bytes

        using-psk := false
        if sh.selected-psk-identity != null:
          if not offered-ticket or sh.selected-psk-identity != 0 or offered-ticket.suite.id != suite.id or not early-secret:
            throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server selected invalid PSK identity")
          using-psk = true
        else if early-secret:
          early-secret.fill 0
          early-secret = null

        if sh.selected-group != offered-group or sh.key-share == null:
          throw (TlsAlertException.fatal ALERT-MISSING-EXTENSION "ServerHello missing matching ECDHE key_share")

        shared-secret = compute-ecdh-shared-secret offered-group eph.private-key sh.key-share
        hs-secrets = key-schedule.derive-handshake-secrets
            --early-secret=(early-secret or key-schedule.derive-early-secret)
            --shared-secret=shared-secret
            --server-hello-transcript-hash=key-schedule.transcript-hash

        record-reader.set-read-keys (TrafficKeys.from-secret suite hs-secrets.server-traffic-secret)
        record-writer.set-write-keys (TrafficKeys.from-secret suite hs-secrets.client-traffic-secret)
        record-reader.allow-plaintext-alerts = true

        hs-enc-reader := HandshakeReader
            (:: read-encrypted-hs-slice_ record-reader)
            --transcript-sink=(:: | b from to | key-schedule.add-transcript b from to)

        ee := parse-encrypted-extensions hs-enc-reader
            --offered-alpn=config.alpn-protocols
            --offered-sni=(sni-host != null)
            --offered-record-size-limit=(config.record-size-limit != null)
            --offered-max-fragment-length=mfl-code

        if ee.record-size-limit != null:
          // RFC 8449 Section 5: record_size_limit takes precedence over max_fragment_length.
          record-writer.apply-peer-record-size-limit ee.record-size-limit
          if config.record-size-limit:
            record-reader.set-local-record-size-limit config.record-size-limit
        else if ee.max-fragment-length != null:
          mfl-bytes := max-fragment-length-bytes ee.max-fragment-length
          record-writer.apply-peer-record-size-limit (mfl-bytes + 1)
          record-reader.set-local-max-fragment-length mfl-bytes

        cert-request/ParsedCertificateRequest? := null
        pre-finished-hash/ByteArray? := null

        if using-psk:
          pre-finished-hash = key-schedule.transcript-hash
        else:
          next-hdr := parse-handshake-header hs-enc-reader --expected-type=null --max-len=(max config.max-certificate-chain-size MAX-CERTIFICATE-REQUEST-SIZE)
          next-type := next-hdr.msg-type
          next-end := next-hdr.end-offset
          if next-type == HS-CERTIFICATE-REQUEST:
            cert-request = parse-certificate-request-body hs-enc-reader next-end
            cert-hdr := parse-handshake-header hs-enc-reader
                --expected-type=HS-CERTIFICATE
                --max-len=config.max-certificate-chain-size
            next-end = cert-hdr.end-offset
          else if next-type != HS-CERTIFICATE:
            throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected Certificate or CertificateRequest, got $next-type")

          leaf-spki := read-and-verify-certificates_ hs-enc-reader next-end server-name config
          cert-transcript-hash := key-schedule.transcript-hash

          cv-hdr := parse-handshake-header hs-enc-reader
              --expected-type=HS-CERTIFICATE-VERIFY
              --max-len=MAX-CERTIFICATE-VERIFY-SIZE
          cv-body := hs-enc-reader.read-bytes cv-hdr.body-len
          hs-enc-reader.sync-transcript
          verify-server-certificate-verify cv-body
              --leaf-spki-der=leaf-spki
              --transcript-hash=cert-transcript-hash
              --offered-schemes=config.signature-algorithms
          pre-finished-hash = key-schedule.transcript-hash

        fin-hdr := parse-handshake-header hs-enc-reader --expected-type=HS-FINISHED --max-len=suite.hash-size
        if fin-hdr.body-len != suite.hash-size:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid server Finished length")
        server-fin := hs-enc-reader.read-bytes fin-hdr.body-len
        hs-enc-reader.sync-transcript
        if hs-enc-reader.has-buffered-chunk or record-reader.has-buffered-encrypted-handshake:
          throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Trailing handshake bytes after server Finished")

        expected-server-fin := key-schedule.compute-finished-verify-data
            --base-key=hs-secrets.server-traffic-secret
            --transcript-hash=(pre-finished-hash as ByteArray)
        if not constant-time-equals server-fin expected-server-fin:
          throw (TlsAlertException.fatal ALERT-DECRYPT-ERROR "Server Finished verify_data mismatch")

        record-reader.allow-ccs = false
        record-reader.allow-plaintext-alerts = false

        app-secrets = key-schedule.derive-application-secrets
            --handshake-secret=hs-secrets.handshake-secret
            --server-finished-transcript-hash=key-schedule.transcript-hash

        if not sent-ccs:
          record-writer.write-change-cipher-spec

        if cert-request != null:
          send-client-certificate_ config.client-certificate cert-request key-schedule record-writer

        client-fin-data := key-schedule.compute-finished-verify-data
            --base-key=hs-secrets.client-traffic-secret
            --transcript-hash=key-schedule.transcript-hash
        client-fin := build-finished client-fin-data
        key-schedule.add-transcript client-fin
        record-writer.write-handshake-flight client-fin
        record-writer.flush-handshake-flight

        // The resumption secret is only needed to accept tickets.
        if config.on-session-ticket:
          res-master = key-schedule.derive-resumption-master-secret
              --master-secret=app-secrets.master-secret
              --client-finished-transcript-hash=key-schedule.transcript-hash
        key-schedule.drop-transcript

        record-reader.set-read-keys (TrafficKeys.from-secret suite app-secrets.server-traffic-secret)
        record-writer.set-write-keys (TrafficKeys.from-secret suite app-secrets.client-traffic-secret)

        ticket-cb/Lambda? := null
        if config.on-session-ticket:
          user-cb := config.on-session-ticket
          bound-name := server-name
          ticket-cb = :: | parsed/ParsedNewSessionTicket negotiated-suite/CipherSuite psk/ByteArray |
            if parsed.lifetime-s <= 0:
              psk.fill 0
            else:
              t := ClientSessionTicket
                  --server-name=bound-name
                  --suite=negotiated-suite
                  --ticket=parsed.ticket
                  --psk=psk
                  --ticket-age-add=parsed.age-add
                  --lifetime-s=(min parsed.lifetime-s MAX-SESSION-TICKET-LIFETIME-S)
              user-cb.call t

        return HandshakeSession
            --suite=suite
            --record-reader=record-reader
            --record-writer=record-writer
            --key-schedule=key-schedule
            --read-secret=app-secrets.server-traffic-secret
            --write-secret=app-secrets.client-traffic-secret
            --alpn-protocol=ee.alpn-protocol
            --server-name=(server-name.is-empty ? null : server-name)
            --session-resumed=using-psk
            --is-client=true
            --resumption-master-secret=res-master
            --new-session-ticket-handler=ticket-cb
    finally: | is-exception exception |
      if eph: eph.private-key.der.fill 0
      if shared-secret: shared-secret.fill 0
      if early-secret: early-secret.fill 0
      if hs-secrets: hs-secrets.clear
      if app-secrets and not is-exception: app-secrets.master-secret.fill 0
      if collector: collector.close
      if key-schedule: key-schedule.drop-transcript
      if is-exception:
        // Traffic secrets were never handed to a socket: wipe all of them.
        if app-secrets: app-secrets.clear
        if res-master: res-master.fill 0
        exc := exception.value
        if exc is TlsAlertException:
          alert := exc as TlsAlertException
          if not alert.from-peer:
            write-alert-best-effort record-writer ALERT-LEVEL-FATAL alert.description
        else if exc == DEADLINE-EXCEEDED-ERROR:
          write-alert-best-effort record-writer ALERT-LEVEL-FATAL ALERT-HANDSHAKE-FAILURE
        record-writer.close
        record-reader.close

  /**
  Sends the client's `Certificate` and `CertificateVerify` in response to the
    $request (RFC 8446 Section 4.4.2), or an empty `Certificate` if there is no
    $certificate or it can't sign with a scheme the server accepts.
  */
  /**
  Reads and verifies the server's certificates, and returns a copy of the leaf's
    `SubjectPublicKeyInfo`.

  This is a separate method so that the certificates (several KB) are garbage
    when it returns. As a local variable of $perform they would stay alive
    until the end of the handshake.
  */
  static read-and-verify-certificates_ reader/HandshakeReader end-offset/int server-name/string config/ClientConfig -> ByteArray:
    certs-der := parse-certificate-message-body reader end-offset
    leaf-spki := verify-certificate-chain certs-der
        --server-name=server-name
        --trust-roots=config.trust-roots
        --spki-pins=config.spki-pins
        --verify-time=config.verify-time
        --allow-unsynced-clock=config.allow-unsynced-clock
        --verify-hostname=config.verify-hostname
    return leaf-spki.copy

  static send-client-certificate_
      certificate/ClientCertificate?
      request/ParsedCertificateRequest
      key-schedule/KeySchedule
      record-writer/RecordWriter -> none:
    scheme := certificate ? (certificate.select-tls13-scheme request.signature-algorithms) : null
    if not scheme:
      empty-cert := build-empty-client-certificate request.context
      key-schedule.add-transcript empty-cert
      record-writer.write-handshake-flight empty-cert
      return
    write-certificate-message
        --certificates=certificate.certificates
        --key-schedule=key-schedule
        --record-writer=record-writer
        --context=request.context
    signature := certificate.sign-tls13 scheme key-schedule.transcript-hash
    cv := build-certificate-verify --signature-scheme=scheme --signature=signature
    key-schedule.add-transcript cv
    record-writer.write-handshake-flight cv

  static read-encrypted-hs-slice_ record-reader/RecordReader -> ByteArray:
    slice := record-reader.read-encrypted-handshake-slice
    if not slice:
      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected EOF during server handshake flight")
    return slice

  static find-suite_ suites/List suite-id/int -> CipherSuite?:
    suites.do: | item |
      s := item as CipherSuite
      if s.id == suite-id: return s
    return null

  static select-ticket_ config/ClientConfig server-name/string -> ClientSessionTicket?:
    t := config.session-ticket
    if not t: return null
    if t.server-name != server-name or not t.is-valid: return null
    if not (find-suite_ config.cipher-suites t.suite.id): return null
    return t

  /**
  Returns the SNI host name for $server-name: `null` for empty names and IP
    literals (RFC 6066 Section 3 forbids literal addresses), and without a
    trailing dot.
  */
  static sni-host-name_ server-name/string -> string?:
    if server-name.is-empty or (parse-ip-literal server-name) != null: return null
    host := server-name
    if host.ends-with ".": host = host[..host.size - 1]
    return host.is-empty ? null : host

/**
Connects a client TLS 1.3 $Socket over an already-connected $raw-socket.

Runs lazily on the first `in.read`/`out.write` or eagerly via `Socket.handshake`.
*/
open-client-socket raw-socket/tcp.Socket --server-name/string="" --config/ClientConfig=ClientConfig -> Socket:
  return Socket.with-handshake raw-socket (:: | sock _ |
    ClientHandshake_.perform sock server-name config
  )
