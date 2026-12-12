// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
TLS 1.2 (RFC 5246) client fallback.

The client always prefers TLS 1.3. When the server answers the (shared)
  `ClientHello` with a TLS 1.2 `ServerHello`, the handshake continues here.

Supported profile:
- Key exchange: ECDHE (`secp256r1`, `secp384r1`, `secp521r1`) with ECDSA or RSA
  server certificates. No static RSA key exchange, no finite-field DHE.
- Ciphers: AES-128-GCM, AES-256-GCM (RFC 5288) and ChaCha20-Poly1305 (RFC 7905).
  No CBC, no RC4, no NULL ciphers.
- Extended master secret (RFC 7627) when the server supports it.
- Secure renegotiation indication (RFC 5746), but renegotiation itself is
  refused; `HelloRequest` messages are ignored.
- Warning alerts are ignored (TLS 1.3 treats them as fatal).
- No session resumption (neither session IDs nor tickets).
- No client certificates: a `CertificateRequest` is answered with an empty
  `Certificate`.
*/

import crypto.ec show EcKey EcKeyPair
import crypto.rsa show RsaKey
import io
import io show BIG-ENDIAN

import .alert
import .cipher-suite
import .client show ClientConfig
import .constant-time show constant-time-equals
import .constants
import .handshake-codec
import .key-schedule
import .record
import .rsa-pss show verify-rsa-pss
import .socket show HandshakeSession
import .x509 show
    verify-certificate-chain
    verify-ecdsa-spki-signature
    verify-rsa-pkcs1-spki-signature

/**
Descriptor for a TLS 1.2 ECDHE AEAD cipher suite.
*/
class Tls12CipherSuite:
  /** Wire 16-bit cipher suite identifier (for example `0xc02b`). */
  id/int
  /** Standard IANA name. */
  name/string
  /**
  The TLS 1.3 suite with the same AEAD and hash.

  Its hash is the PRF hash, and its AEAD protects the records.
  */
  aead/CipherSuite
  /** Whether the server must authenticate with an ECDSA (rather than RSA) key. */
  is-ecdsa/bool
  /** Size of the implicit nonce part derived from the key block. */
  fixed-iv-size/int
  /** Size of the explicit nonce sent in every record. */
  explicit-nonce-size/int

  constructor --.id --.name --.aead --.is-ecdsa --is-gcm/bool:
    fixed-iv-size = is-gcm ? 4 : 12
    explicit-nonce-size = is-gcm ? 8 : 0

  stringify -> string:
    return name

/** `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xc02b`). */
TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256 ::= Tls12CipherSuite
    --id=0xc02b
    --name="TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
    --aead=TLS-AES-128-GCM-SHA256
    --is-ecdsa
    --is-gcm

/** `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (`0xc02f`). */
TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256 ::= Tls12CipherSuite
    --id=0xc02f
    --name="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    --aead=TLS-AES-128-GCM-SHA256
    --no-is-ecdsa
    --is-gcm

/** `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` (`0xc02c`). */
TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384 ::= Tls12CipherSuite
    --id=0xc02c
    --name="TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
    --aead=TLS-AES-256-GCM-SHA384
    --is-ecdsa
    --is-gcm

/** `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (`0xc030`). */
TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384 ::= Tls12CipherSuite
    --id=0xc030
    --name="TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    --aead=TLS-AES-256-GCM-SHA384
    --no-is-ecdsa
    --is-gcm

/** `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (`0xcca9`). */
TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256 ::= Tls12CipherSuite
    --id=0xcca9
    --name="TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
    --aead=TLS-CHACHA20-POLY1305-SHA256
    --is-ecdsa
    --no-is-gcm

/** `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (`0xcca8`). */
TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256 ::= Tls12CipherSuite
    --id=0xcca8
    --name="TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
    --aead=TLS-CHACHA20-POLY1305-SHA256
    --no-is-ecdsa
    --no-is-gcm

/** Default offered TLS 1.2 cipher suites. */
DEFAULT-TLS12-CLIENT-CIPHER-SUITES ::= [
  TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256,
  TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256,
  TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384,
  TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384,
  TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256,
  TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256,
]

/**
Signature schemes that are only offered for TLS 1.2 `ServerKeyExchange`
  signatures, in addition to $ClientConfig.signature-algorithms.

TLS 1.3 forbids RSASSA-PKCS1-v1_5 in `CertificateVerify`, but most TLS 1.2
  servers with RSA certificates sign with it.
*/
DEFAULT-TLS12-SIGNATURE-ALGORITHMS ::= [
  SIGNATURE-RSA-PKCS1-SHA256,
  SIGNATURE-RSA-PKCS1-SHA384,
  SIGNATURE-RSA-PKCS1-SHA512,
]

/** Signature schemes this package can verify in a TLS 1.2 `ServerKeyExchange`. */
SUPPORTED-TLS12-SIGNATURE-SCHEMES ::= SUPPORTED-SIGNATURE-SCHEMES + DEFAULT-TLS12-SIGNATURE-ALGORITHMS

/**
Configuration of the TLS 1.2 fallback of a client ($ClientConfig.tls12).
*/
class Tls12Config:
  /** Ordered list of offered $Tls12CipherSuite instances. */
  cipher-suites/List
  /**
  Signature schemes offered in addition to $ClientConfig.signature-algorithms,
    and only accepted in TLS 1.2.
  */
  signature-algorithms/List
  /**
  Whether to abort the handshake if the server does not support the extended
    master secret (RFC 7627).

  This client never resumes sessions, renegotiates, or authenticates with a
    certificate, so the attacks that the extended master secret prevents do not
    apply. Some older servers do not support it.
  */
  require-extended-master-secret/bool

  constructor
      --.cipher-suites=DEFAULT-TLS12-CLIENT-CIPHER-SUITES
      --.signature-algorithms=DEFAULT-TLS12-SIGNATURE-ALGORITHMS
      --.require-extended-master-secret=false:
    if cipher-suites.is-empty:
      throw "INVALID_ARGUMENT: cipher-suites must not be empty"
    cipher-suites.do:
      if it is not Tls12CipherSuite: throw "INVALID_ARGUMENT: cipher-suites must contain Tls12CipherSuite objects"
    signature-algorithms.do:
      if not SUPPORTED-TLS12-SIGNATURE-SCHEMES.contains it:
        throw "INVALID_ARGUMENT: unsupported signature scheme $it"

  /** The IDs of the $cipher-suites. */
  cipher-suite-ids -> List:
    return cipher-suites.map: (it as Tls12CipherSuite).id

  /** The $Tls12CipherSuite.aead suites of the $cipher-suites. */
  aead-suites -> List:
    return cipher-suites.map: (it as Tls12CipherSuite).aead

  /** The offered suite with the given $id, or `null`. */
  find-suite id/int -> Tls12CipherSuite?:
    cipher-suites.do: | item |
      suite := item as Tls12CipherSuite
      if suite.id == id: return suite
    return null

  /**
  Continues a client handshake after the server selected TLS 1.2 in $server-hello.

  The $transcript must contain the `ClientHello` and the `ServerHello`. The
    $hs-reader is positioned right after the `ServerHello`.
  */
  continue-client-handshake_
      --config/ClientConfig
      --server-name/string
      --server-hello/ParsedServerHello
      --offered-session-id/ByteArray
      --client-random/ByteArray
      --hs-reader/HandshakeReader
      --record-reader/RecordReader
      --record-writer/RecordWriter
      --transcript/KeySchedule
      --key-share-group/int
      --key-share/EcKeyPair -> HandshakeSession:
    suite := find-suite server-hello.cipher-suite-id
    if not suite:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server selected unoffered cipher suite")
    handshake := Tls12ClientHandshake_
        --config=config
        --tls12=this
        --suite=suite
        --server-name=server-name
        --server-hello=server-hello
        --client-random=client-random
        --hs-reader=hs-reader
        --record-reader=record-reader
        --record-writer=record-writer
        --transcript=transcript
    return handshake.run
        --offered-session-id=offered-session-id
        --key-share-group=key-share-group
        --key-share=key-share

/**
The TLS 1.2 pseudorandom function (RFC 5246 Section 5) using the HMAC of
  $suite's hash.
*/
tls12-prf suite/CipherSuite secret/ByteArray label/string seed/ByteArray length/int -> ByteArray:
  label-bytes := label.to-byte-array
  label-seed := ByteArray (label-bytes.size + seed.size)
  label-seed.replace 0 label-bytes
  label-seed.replace label-bytes.size seed
  out := ByteArray length
  a := label-seed  // A(0).
  pos := 0
  while pos < length:
    mac := suite.new-hmac secret
    mac.add a
    a = mac.get  // A(i) = HMAC(secret, A(i-1)).
    mac = suite.new-hmac secret
    mac.add a
    mac.add label-seed
    block := mac.get
    take := min block.size (length - pos)
    out.replace pos block 0 take
    block.fill 0
    pos += take
  a.fill 0
  return out

class Tls12ClientHandshake_:
  static MASTER-SECRET-SIZE_ ::= 48
  static VERIFY-DATA-SIZE_ ::= 12
  static NAMED-CURVE_ ::= 3
  // The CertificateRequest body is skipped (streamed), not buffered, but its
  // list of acceptable CAs can be long: some servers send hundreds of names.
  static MAX-CERTIFICATE-REQUEST-SIZE_ ::= 1 << 20
  static MAX-HELLO-REQUESTS_ ::= 16

  config_/ClientConfig
  tls12_/Tls12Config
  suite_/Tls12CipherSuite
  server-name_/string
  server-hello_/ParsedServerHello
  client-random_/ByteArray
  hs-reader_/HandshakeReader
  record-reader_/RecordReader
  record-writer_/RecordWriter
  transcript_/KeySchedule
  hello-requests_/int := 0

  constructor
      --config/ClientConfig
      --tls12/Tls12Config
      --suite/Tls12CipherSuite
      --server-name/string
      --server-hello/ParsedServerHello
      --client-random/ByteArray
      --hs-reader/HandshakeReader
      --record-reader/RecordReader
      --record-writer/RecordWriter
      --transcript/KeySchedule:
    config_ = config
    tls12_ = tls12
    suite_ = suite
    server-name_ = server-name
    server-hello_ = server-hello
    client-random_ = client-random
    hs-reader_ = hs-reader
    record-reader_ = record-reader
    record-writer_ = record-writer
    transcript_ = transcript

  run --offered-session-id/ByteArray --key-share-group/int --key-share/EcKeyPair -> HandshakeSession:
    sh := server-hello_
    aead := suite_.aead

    // Renegotiation is not supported, so in TLS 1.2 every ChangeCipherSpec is real.
    record-reader_.allow-ccs = false
    // TLS 1.2 peers may send warning alerts and continue (repeated control
    // records are still bounded by the record reader).
    record-reader_.ignore-warning-alerts = true

    // We never offer a session for resumption: a server that echoes our
    // random session ID claims to resume a session we don't have.
    if not sh.legacy-session-id.is-empty and sh.legacy-session-id == offered-session-id:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server resumed a session that was not offered")
    if tls12_.require-extended-master-secret and not sh.extended-master-secret:
      throw (TlsAlertException.fatal ALERT-HANDSHAKE-FAILURE "Server does not support extended_master_secret")

    apply-record-limits_

    hs-reader_.set-transcript-sink (:: | b from to | transcript_.add-transcript b from to)

    // Server Certificate.
    cert-hdr := read-header_ hs-reader_
        --expected-type=HS-CERTIFICATE
        --max-len=config_.max-certificate-chain-size
    certs-der := parse-certificate-body_ cert-hdr.end-offset
    leaf-spki := verify-certificate-chain certs-der
        --server-name=server-name_
        --trust-roots=config_.trust-roots
        --spki-pins=config_.spki-pins
        --verify-time=config_.verify-time
        --allow-unsynced-clock=config_.allow-unsynced-clock
        --verify-hostname=config_.verify-hostname

    // ServerKeyExchange.
    ske-hdr := read-header_ hs-reader_
        --expected-type=HS-SERVER-KEY-EXCHANGE
        --max-len=MAX-SERVER-KEY-EXCHANGE-SIZE
    ske := hs-reader_.read-bytes ske-hdr.body-len
    hs-reader_.sync-transcript
    if ske.size < 4 or ske[0] != NAMED-CURVE_:
      throw (TlsAlertException.fatal ALERT-HANDSHAKE-FAILURE "ServerKeyExchange must use a named curve")
    group := BIG-ENDIAN.uint16 ske 1
    if not config_.preferred-groups.contains group:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server selected unoffered group $group")
    params-end := 4 + ske[3]
    if params-end + 4 > ske.size:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated ServerKeyExchange")
    server-point := ske[4..params-end]
    scheme := BIG-ENDIAN.uint16 ske params-end
    sig-len := BIG-ENDIAN.uint16 ske (params-end + 2)
    if params-end + 4 + sig-len != ske.size:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid ServerKeyExchange signature length")
    // RFC 8422 Section 5.4: the signature covers both randoms and the parameters.
    signed := ByteArray (64 + params-end)
    signed.replace 0 client-random_
    signed.replace 32 sh.random
    signed.replace 64 ske 0 params-end
    verify-signature_ scheme signed ske[params-end + 4..] leaf-spki

    // Optional CertificateRequest, then ServerHelloDone.
    next := read-header_ hs-reader_ --max-len=MAX-CERTIFICATE-REQUEST-SIZE_
    certificate-requested := false
    if next.msg-type == HS-CERTIFICATE-REQUEST:
      // We don't have a client certificate; the body doesn't matter.
      hs-reader_.skip next.body-len
      hs-reader_.sync-transcript
      certificate-requested = true
      next = read-header_ hs-reader_ --max-len=0
    if next.msg-type != HS-SERVER-HELLO-DONE:
      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected ServerHelloDone, got $next.msg-type")
    if next.body-len != 0:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Non-empty ServerHelloDone")
    hs-reader_.sync-transcript
    skip-trailing-hello-requests_ hs-reader_ --record-reader=record-reader_

    eph/EcKeyPair := key-share
    own-eph/EcKeyPair? := null
    pre-master/ByteArray? := null
    master/ByteArray? := null
    key-block/ByteArray? := null
    try:
      // Reuse the (unused) TLS 1.3 key share if the curve matches.
      if group != key-share-group:
        own-eph = generate-ecdh-key-pair group
        eph = own-eph
      pre-master = compute-ecdh-shared-secret group eph.private-key server-point

      flight := io.Buffer
      if certificate-requested:
        // RFC 5246 Section 7.4.6: an empty certificate_list.
        empty-cert := encode-handshake-message HS-CERTIFICATE #[0, 0, 0]
        transcript_.add-transcript empty-cert
        flight.write empty-cert
      client-point := encode-ecdh-key-share group eph
      cke-body := ByteArray (1 + client-point.size)
      cke-body[0] = client-point.size
      cke-body.replace 1 client-point
      cke := encode-handshake-message HS-CLIENT-KEY-EXCHANGE cke-body
      transcript_.add-transcript cke
      flight.write cke

      if sh.extended-master-secret:
        // RFC 7627 Section 4: the session hash covers everything up to ClientKeyExchange.
        master = tls12-prf aead pre-master "extended master secret" transcript_.transcript-hash MASTER-SECRET-SIZE_
      else:
        master = tls12-prf aead pre-master "master secret" (client-random_ + sh.random) MASTER-SECRET-SIZE_

      key-size := aead.key-size
      iv-size := suite_.fixed-iv-size
      key-block = tls12-prf aead master "key expansion" (sh.random + client-random_) (2 * key-size + 2 * iv-size)
      client-keys := TrafficKeys
          --key=key-block[0..key-size].copy
          --iv=key-block[2 * key-size..2 * key-size + iv-size].copy
      server-keys := TrafficKeys
          --key=key-block[key-size..2 * key-size].copy
          --iv=key-block[2 * key-size + iv-size..2 * key-size + 2 * iv-size].copy

      client-verify := tls12-prf aead master "client finished" transcript_.transcript-hash VERIFY-DATA-SIZE_
      client-finished := build-finished client-verify
      transcript_.add-transcript client-finished
      expected-server-verify := tls12-prf aead master "server finished" transcript_.transcript-hash VERIFY-DATA-SIZE_

      record-writer_.write-plaintext-handshake flight.bytes
      record-writer_.write-change-cipher-spec
      record-writer_.set-tls12-write-keys client-keys --explicit-nonce-size=suite_.explicit-nonce-size
      record-writer_.write-encrypted client-finished --content-type=RECORD-TYPE-HANDSHAKE

      record-reader_.read-tls12-change-cipher-spec
      record-reader_.set-tls12-read-keys server-keys --explicit-nonce-size=suite_.explicit-nonce-size

      fin-reader := HandshakeReader:: read-encrypted-handshake-chunk_
      fin-hdr := read-header_ fin-reader --expected-type=HS-FINISHED --max-len=VERIFY-DATA-SIZE_
      if fin-hdr.body-len != VERIFY-DATA-SIZE_:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid server Finished length")
      server-verify := fin-reader.read-bytes VERIFY-DATA-SIZE_
      skip-trailing-hello-requests_ fin-reader
      if not constant-time-equals server-verify expected-server-verify:
        throw (TlsAlertException.fatal ALERT-DECRYPT-ERROR "Server Finished verify_data mismatch")
      transcript_.drop-transcript
    finally:
      if own-eph: own-eph.private-key.der.fill 0
      if pre-master: pre-master.fill 0
      if master: master.fill 0
      if key-block: key-block.fill 0

    return HandshakeSession
        --suite=aead
        --tls12-suite=suite_
        --record-reader=record-reader_
        --record-writer=record-writer_
        --key-schedule=transcript_
        --read-secret=(ByteArray 0)
        --write-secret=(ByteArray 0)
        --alpn-protocol=sh.alpn-protocol
        --server-name=(server-name_.is-empty ? null : server-name_)
        --session-resumed=false
        --is-client=true

  /**
  Reads the next handshake header from $reader, skipping `HelloRequest`
    messages, which the client must ignore while negotiating and which are not
    part of the transcript (RFC 5246 Section 7.4.1.1).
  */
  read-header_ reader/HandshakeReader --expected-type/int?=null --max-len/int -> HandshakeHeader:
    while true:
      // Hash everything before the header, so that only a HelloRequest's
      // own bytes can be discarded below. The header may span records.
      reader.sync-transcript
      hdr := reader.defer-transcript: parse-handshake-header reader --max-len=max-len
      if hdr.msg-type == HS-HELLO-REQUEST:
        skip-hello-request_ reader hdr
        continue
      if expected-type != null and hdr.msg-type != expected-type:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected handshake type $expected-type, got $hdr.msg-type")
      return hdr

  skip-hello-request_ reader/HandshakeReader hdr/HandshakeHeader -> none:
    if hdr.body-len != 0:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid HelloRequest length")
    reader.discard-unsynced-transcript
    hello-requests_++
    if hello-requests_ > MAX-HELLO-REQUESTS_:
      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Too many HelloRequest messages")

  /**
  Skips `HelloRequest` messages that follow the last message of a server flight
    in the same record. Anything else there is an error.
  */
  skip-trailing-hello-requests_ reader/HandshakeReader --record-reader/RecordReader?=null -> none:
    while reader.has-buffered-chunk or (record-reader and record-reader.has-buffered-plaintext-handshake):
      reader.sync-transcript
      // The body isn't read, so any declared size is fine here.
      hdr := reader.defer-transcript: parse-handshake-header reader --max-len=0xff_ffff
      if hdr.msg-type != HS-HELLO-REQUEST:
        throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected handshake message $hdr.msg-type after server flight")
      skip-hello-request_ reader hdr

  apply-record-limits_ -> none:
    sh := server-hello_
    if sh.record-size-limit != null:
      // RFC 8449 Section 4: in TLS 1.2 the limit counts plaintext bytes only.
      record-writer_.apply-tls12-plaintext-limit sh.record-size-limit
      if config_.record-size-limit:
        record-reader_.set-local-record-size-limit config_.record-size-limit
    else if sh.max-fragment-length != null:
      mfl-bytes := max-fragment-length-bytes sh.max-fragment-length
      record-writer_.apply-tls12-plaintext-limit mfl-bytes
      record-reader_.set-local-max-fragment-length mfl-bytes

  /** Parses a TLS 1.2 `Certificate` body (RFC 5246 Section 7.4.2). */
  parse-certificate-body_ end-offset/int -> List:
    reader := hs-reader_
    certs := []
    err := catch --unwind=(: it != io.Reader.UNEXPECTED-END-OF-READER):
      if reader.processed + 3 > end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated Certificate message")
      list-len := reader.big-endian.read-uint24
      if reader.processed + list-len != end-offset:
        throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid Certificate list length")
      while reader.processed < end-offset:
        if certs.size >= MAX-CERT-CHAIN-LENGTH:
          throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain exceeds $MAX-CERT-CHAIN-LENGTH certs")
        if reader.processed + 3 > end-offset:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated certificate length")
        der-len := reader.big-endian.read-uint24
        if der-len == 0 or reader.processed + der-len > end-offset:
          throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Invalid certificate DER length")
        certs.add (reader.read-bytes der-len)
    if err:
      throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Truncated Certificate message")
    reader.sync-transcript
    return certs

  verify-signature_ scheme/int signed/ByteArray signature/ByteArray leaf-spki/ByteArray -> none:
    offered := config_.signature-algorithms.contains scheme or tls12_.signature-algorithms.contains scheme
    if not offered:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Server used unoffered signature scheme $scheme")
    is-ecdsa-scheme := scheme == SIGNATURE-ECDSA-SECP256R1-SHA256
        or scheme == SIGNATURE-ECDSA-SECP384R1-SHA384
        or scheme == SIGNATURE-ECDSA-SECP521R1-SHA512
    if is-ecdsa-scheme != suite_.is-ecdsa:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Signature scheme $scheme does not match $suite_.name")

    verified := false
    if scheme == SIGNATURE-ECDSA-SECP256R1-SHA256:
      verified = verify-ecdsa-spki-signature leaf-spki signed signature EcKey.SHA-256
    else if scheme == SIGNATURE-ECDSA-SECP384R1-SHA384:
      verified = verify-ecdsa-spki-signature leaf-spki signed signature EcKey.SHA-384
    else if scheme == SIGNATURE-ECDSA-SECP521R1-SHA512:
      verified = verify-ecdsa-spki-signature leaf-spki signed signature EcKey.SHA-512
    else if scheme == SIGNATURE-RSA-PKCS1-SHA256:
      verified = verify-rsa-pkcs1-spki-signature leaf-spki signed signature RsaKey.SHA-256
    else if scheme == SIGNATURE-RSA-PKCS1-SHA384:
      verified = verify-rsa-pkcs1-spki-signature leaf-spki signed signature RsaKey.SHA-384
    else if scheme == SIGNATURE-RSA-PKCS1-SHA512:
      verified = verify-rsa-pkcs1-spki-signature leaf-spki signed signature RsaKey.SHA-512
    else if scheme == SIGNATURE-RSA-PSS-RSAE-SHA256:
      verified = verify-rsa-pss leaf-spki signed signature --hash-bits=256
    else if scheme == SIGNATURE-RSA-PSS-RSAE-SHA384:
      verified = verify-rsa-pss leaf-spki signed signature --hash-bits=384
    else if scheme == SIGNATURE-RSA-PSS-RSAE-SHA512:
      verified = verify-rsa-pss leaf-spki signed signature --hash-bits=512
    else:
      throw (TlsAlertException.fatal ALERT-ILLEGAL-PARAMETER "Unsupported signature scheme $scheme")
    if not verified:
      throw (TlsAlertException.fatal ALERT-DECRYPT-ERROR "ServerKeyExchange signature invalid")

  read-encrypted-handshake-chunk_ -> ByteArray?:
    rec := record-reader_.read-encrypted
    if not rec:
      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Unexpected EOF before server Finished")
    if rec.content-type != RECORD-TYPE-HANDSHAKE:
      throw (TlsAlertException.fatal ALERT-UNEXPECTED-MESSAGE "Expected encrypted handshake record, got $rec.content-type")
    return rec.read-all
