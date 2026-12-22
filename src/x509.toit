// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.ec show EcKey
import crypto.rsa show RsaKey
import crypto.sha show Sha256
import net

import .alert
import .constant-time show constant-time-equals
import .constants
import .der
import .rsa-pss show RsaPublicKey parse-rsassa-pss-params verify-rsa-pss

/** X.509 extension and attribute OIDs. */
OID-AT-COMMON-NAME_ ::= #[0x55, 0x04, 0x03]
OID-EXT-KEY-USAGE_ ::= #[0x55, 0x1d, 0x0f]
OID-EXT-SUBJECT-ALT-NAME_ ::= #[0x55, 0x1d, 0x11]
OID-EXT-BASIC-CONSTRAINTS_ ::= #[0x55, 0x1d, 0x13]
OID-EXT-NAME-CONSTRAINTS_ ::= #[0x55, 0x1d, 0x1e]
OID-EXT-EXT-KEY-USAGE_ ::= #[0x55, 0x1d, 0x25]
OID-EXT-AUTH-KEY-ID_ ::= #[0x55, 0x1d, 0x23]
OID-EXT-SUBJ-KEY-ID_ ::= #[0x55, 0x1d, 0x0e]
OID-EXT-CRL-DIST_ ::= #[0x55, 0x1d, 0x1f]
OID-EXT-CERT-POLICIES_ ::= #[0x55, 0x1d, 0x20]
OID-EXT-AIA_ ::= #[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]
OID-EXT-SCT_ ::= #[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02]

OID-KP-SERVER-AUTH_ ::= #[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]

/** Reasonable threshold below which an ESP32 without RTC/NTP has an unsynchronized clock. */
MIN-VALID-RTC-EPOCH-S_ ::= 1765000000  // ~2025-12-06

/**
Compact X.509 trust anchor storing only the CA's canonical DER `subject` DN and
DER `SubjectPublicKeyInfo`.
*/
class TrustAnchor:
  /** Human-readable CA label. */
  name/string
  /** Canonical DER TLV of the CA's `subject` Name. */
  subject-dn-der/ByteArray
  /** Canonical DER TLV of the CA's `SubjectPublicKeyInfo`. */
  spki-der/ByteArray

  constructor --.name/string="" --.subject-dn-der --.spki-der:

  /** Extracts a $TrustAnchor from a DER-encoded X.509 CA certificate. */
  static from-der der/ByteArray --name/string="" -> TrustAnchor:
    parsed := ParsedX509Certificate.parse der
    effective-name := name.is-empty ? (parsed.common-name or "") : name
    return TrustAnchor
        --name=effective-name
        --subject-dn-der=parsed.subject-dn-der
        --spki-der=parsed.spki-der

  /** Parses all `-----BEGIN CERTIFICATE-----` blocks from $pem into a `List` of $TrustAnchor. */
  static list-from-pem pem/string -> List:
    ders := parse-pem-certificates pem
    return List ders.size: TrustAnchor.from-der (ders[it] as ByteArray)

/**
Parsed X.509 v1/v3 certificate fields required for TLS 1.3 Web PKI verification.
*/
class ParsedX509Certificate:
  tbs-der/ByteArray
  sig-alg-oid/ByteArray
  sig-alg-params/ByteArray?
  signature-bytes/ByteArray

  version/int
  issuer-dn-der/ByteArray
  not-before-epoch-s/int
  not-after-epoch-s/int
  subject-dn-der/ByteArray
  common-name/string?
  spki-der/ByteArray
  spki-sha256_/ByteArray? := null

  is-ca/bool := false
  path-len-constraint/int? := null
  has-key-usage/bool := false
  ku-digital-signature/bool := false
  ku-key-cert-sign/bool := false
  has-ext-key-usage/bool := false
  eku-server-auth/bool := false
  dns-names/List := []
  ip-addresses/List := []

  constructor.internal_
      --.tbs-der
      --.sig-alg-oid
      --.sig-alg-params
      --.signature-bytes
      --.version
      --.issuer-dn-der
      --.not-before-epoch-s
      --.not-after-epoch-s
      --.subject-dn-der
      --.common-name
      --.spki-der:

  spki-sha256 -> ByteArray:
    if not spki-sha256_:
      h := Sha256
      h.add spki-der
      spki-sha256_ = h.get
    return spki-sha256_

  /** Parses a DER-encoded X.509 certificate, throwing `TlsAlertException` on syntax errors. */
  static parse cert-der/ByteArray -> ParsedX509Certificate:
    cert/ParsedX509Certificate? := null
    err := catch --unwind=(: it is TlsAlertException or is-unrecoverable-error it):
      cert = parse-der_ cert-der
    if err or not cert:
      throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Invalid X.509 certificate ($err)")
    return cert

  static parse-der_ cert-der/ByteArray -> ParsedX509Certificate:
    root := DerReader cert-der
    outer := root.read-child 0x30
    if root.has-more: throw "Trailing bytes after Certificate"

    tbs-tlv := outer.read-tlv 0x30
    tbs-der := cert-der[tbs-tlv.tlv-from..tbs-tlv.value-to]
    tbs := DerReader cert-der --from=tbs-tlv.value-from --to=tbs-tlv.value-to

    outer-alg-raw := outer.read-raw-tlv 0x30
    sig-alg-reader := DerReader outer-alg-raw
    alg-seq := sig-alg-reader.read-child 0x30
    sig-alg-oid := alg-seq.read-oid
    sig-alg-params := alg-seq.has-more ? (alg-seq.read-raw-tlv) : null
    if alg-seq.has-more: throw "Trailing bytes in signatureAlgorithm"

    sig-bytes := outer.read-bit-string-bytes
    if outer.has-more: throw "Trailing bytes in outer Certificate"

    // Version is optional EXPLICIT [0] defaulting to v1 (0 -> version 1).
    version := 1
    if tbs.has-more and tbs.peek-tag == 0xa0:
      ver-wrap := tbs.read-child 0xa0
      ver-bytes := ver-wrap.read-integer-bytes
      if ver-wrap.has-more or ver-bytes.size != 1: throw "Invalid version"
      version = ver-bytes[0] + 1
      if version != 3 and version != 2 and version != 1:
        throw "Unsupported X.509 version $version"

    // serialNumber
    tbs.skip 0x02

    // inner signature AlgorithmIdentifier must match outer signatureAlgorithm byte-for-byte.
    inner-alg-raw := tbs.read-raw-tlv 0x30
    if inner-alg-raw != outer-alg-raw:
      throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Inner/outer signatureAlgorithm mismatch")

    // issuer Name
    issuer-dn-der := tbs.read-raw-tlv 0x30

    // validity SEQUENCE
    val-seq := tbs.read-child 0x30
    not-before := parse-asn1-time_ val-seq
    not-after := parse-asn1-time_ val-seq
    if val-seq.has-more: throw "Trailing bytes in validity"
    if not-before > not-after: throw "Invalid X.509 validity range"

    // subject Name
    subject-dn-der := tbs.read-raw-tlv 0x30
    cn := parse-common-name_ subject-dn-der

    // subjectPublicKeyInfo
    spki-der := tbs.read-raw-tlv 0x30

    // Skip optional issuerUniqueID [1] and subjectUniqueID [2].
    if tbs.has-more and tbs.peek-tag == 0x81:
      if version == 1: throw "issuerUniqueID invalid in v1"
      tbs.skip 0x81
    if tbs.has-more and tbs.peek-tag == 0x82:
      if version == 1: throw "subjectUniqueID invalid in v1"
      tbs.skip 0x82

    parsed := ParsedX509Certificate.internal_
        --tbs-der=tbs-der
        --sig-alg-oid=sig-alg-oid
        --sig-alg-params=sig-alg-params
        --signature-bytes=sig-bytes
        --version=version
        --issuer-dn-der=issuer-dn-der
        --not-before-epoch-s=not-before
        --not-after-epoch-s=not-after
        --subject-dn-der=subject-dn-der
        --common-name=cn
        --spki-der=spki-der

    // Parse EXPLICIT [3] extensions (v3 only).
    if tbs.has-more and tbs.peek-tag == 0xa3:
      if version != 3: throw "Extensions require X.509 v3"
      ext-wrap := tbs.read-child 0xa3
      ext-list := ext-wrap.read-child 0x30
      if ext-wrap.has-more: throw "Trailing bytes in [3] extensions"
      parse-extensions_ ext-list parsed

    if tbs.has-more: throw "Trailing fields in TBSCertificate"
    return parsed

  static parse-extensions_ ext-list/DerReader parsed/ParsedX509Certificate -> none:
    seen-oids := {}
    while ext-list.has-more:
      ext := ext-list.read-child 0x30
      oid := ext.read-oid
      if seen-oids.contains oid:
        throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Duplicate X.509 extension")
      seen-oids.add oid

      critical := false
      if ext.has-more and ext.peek-tag == 0x01:
        bool-val := ext.read-value 0x01
        if bool-val.size != 1 or (bool-val[0] != 0x00 and bool-val[0] != 0xff):
          throw "Invalid DER BOOLEAN in extension"
        critical = bool-val[0] == 0xff

      val-bytes := ext.read-value 0x04
      if ext.has-more: throw "Trailing bytes in X.509 extension"

      if oid == OID-EXT-BASIC-CONSTRAINTS_:
        parse-basic-constraints_ val-bytes parsed
      else if oid == OID-EXT-KEY-USAGE_:
        parse-key-usage_ val-bytes parsed
      else if oid == OID-EXT-EXT-KEY-USAGE_:
        parse-ext-key-usage_ val-bytes parsed
      else if oid == OID-EXT-SUBJECT-ALT-NAME_:
        parse-san_ val-bytes parsed
      else if oid == OID-EXT-NAME-CONSTRAINTS_:
        throw (TlsAlertException.fatal ALERT-UNSUPPORTED-CERTIFICATE "NameConstraints X.509 extension not supported")
      else if critical:
        // Reject unknown critical extensions.
        throw (TlsAlertException.fatal ALERT-UNSUPPORTED-CERTIFICATE "Unsupported critical X.509 extension")

  static parse-basic-constraints_ val-bytes/ByteArray parsed/ParsedX509Certificate -> none:
    r := DerReader val-bytes
    seq := r.read-child 0x30
    if r.has-more: throw "Trailing bytes in BasicConstraints"
    if seq.has-more and seq.peek-tag == 0x01:
      bool-val := seq.read-value 0x01
      if bool-val.size != 1 or (bool-val[0] != 0x00 and bool-val[0] != 0xff):
        throw "Invalid BOOLEAN in BasicConstraints"
      parsed.is-ca = bool-val[0] == 0xff
    if seq.has-more and seq.peek-tag == 0x02:
      plen := seq.read-integer-bytes
      if plen.size > 4: throw "pathLenConstraint too large"
      v := 0
      plen.do: v = (v << 8) | it
      parsed.path-len-constraint = v
    if seq.has-more: throw "Trailing bytes in BasicConstraints sequence"

  static parse-key-usage_ val-bytes/ByteArray parsed/ParsedX509Certificate -> none:
    r := DerReader val-bytes
    raw := r.read-value 0x03
    if r.has-more or raw.size < 2: throw "Invalid KeyUsage"
    unused-bits := raw[0]
    if unused-bits > 7: throw "Invalid KeyUsage unused bits"
    if (raw[raw.size - 1] & ((1 << unused-bits) - 1)) != 0:
      throw "Invalid KeyUsage non-zero padding bits"
    parsed.has-key-usage = true
    byte0 := raw[1]
    used-bits-in-byte0 := raw.size == 2 ? (8 - unused-bits) : 8
    // ASN.1 BIT STRING big-endian bit numbering: bit 0 = 0x80 (digitalSignature), bit 5 = 0x04 (keyCertSign).
    parsed.ku-digital-signature = used-bits-in-byte0 >= 1 and (byte0 & 0x80) != 0
    parsed.ku-key-cert-sign = used-bits-in-byte0 >= 6 and (byte0 & 0x04) != 0

  static parse-ext-key-usage_ val-bytes/ByteArray parsed/ParsedX509Certificate -> none:
    r := DerReader val-bytes
    seq := r.read-child 0x30
    if r.has-more or not seq.has-more: throw "Invalid ExtKeyUsage"
    parsed.has-ext-key-usage = true
    while seq.has-more:
      oid := seq.read-oid
      if oid == OID-KP-SERVER-AUTH_:
        parsed.eku-server-auth = true

  static parse-san_ val-bytes/ByteArray parsed/ParsedX509Certificate -> none:
    r := DerReader val-bytes
    seq := r.read-child 0x30
    if r.has-more or not seq.has-more: throw "Invalid SAN"
    while seq.has-more:
      tag := seq.peek-tag
      if tag == 0x82:
        name := seq.read-value 0x82
        if name.is-empty: throw "Empty dNSName SAN"
        name.do: | b |
          if b == 0 or b > 0x7f: throw "Non-ASCII dNSName SAN"
        parsed.dns-names.add name.to-string
      else if tag == 0x87:
        ip-bytes := seq.read-value 0x87
        if ip-bytes.size != 4 and ip-bytes.size != 16:
          throw "Invalid iPAddress SAN length"
        parsed.ip-addresses.add ip-bytes
      else:
        seq.skip

parse-common-name_ name-der/ByteArray -> string?:
  cn/string? := null
  catch --unwind=(: is-unrecoverable-error it):
    r := DerReader name-der
    seq := r.read-child 0x30
    while seq.has-more:
      rdn := seq.read-child 0x31
      while rdn.has-more:
        atv := rdn.read-child 0x30
        oid := atv.read-oid
        val := atv.read-value
        if oid == OID-AT-COMMON-NAME_:
          cn = val.to-string-non-throwing
  return cn

parse-asn1-time_ reader/DerReader -> int:
  tag := reader.peek-tag
  if tag == 0x17:
    bytes := reader.read-value 0x17
    if bytes.size != 13 or bytes[12] != 'Z': throw "Invalid UTCTime"
    yy := parse-2digits_ bytes 0
    year := yy >= 50 ? 1900 + yy : 2000 + yy
    month := parse-2digits_ bytes 2
    day := parse-2digits_ bytes 4
    hh := parse-2digits_ bytes 6
    mm := parse-2digits_ bytes 8
    ss := parse-2digits_ bytes 10
    return civil-to-epoch-s_ year month day hh mm ss
  if tag == 0x18:
    bytes := reader.read-value 0x18
    if bytes.size != 15 or bytes[14] != 'Z': throw "Invalid GeneralizedTime"
    century := parse-2digits_ bytes 0
    yy := parse-2digits_ bytes 2
    year := century * 100 + yy
    month := parse-2digits_ bytes 4
    day := parse-2digits_ bytes 6
    hh := parse-2digits_ bytes 8
    mm := parse-2digits_ bytes 10
    ss := parse-2digits_ bytes 12
    return civil-to-epoch-s_ year month day hh mm ss
  throw "Unsupported ASN.1 time tag $tag"

parse-2digits_ b/ByteArray offset/int -> int:
  d0 := b[offset] - '0'
  d1 := b[offset + 1] - '0'
  if d0 < 0 or d0 > 9 or d1 < 0 or d1 > 9: throw "Invalid ASCII digits in time"
  return d0 * 10 + d1

civil-to-epoch-s_ year/int month/int day/int hh/int mm/int ss/int -> int:
  if month < 1 or month > 12 or hh > 23 or mm > 59 or ss > 59:
    throw "Out-of-range calendar time"
  max-day := 31
  if month == 4 or month == 6 or month == 9 or month == 11:
    max-day = 30
  else if month == 2:
    is-leap := (year % 4 == 0) and (year % 100 != 0 or year % 400 == 0)
    max-day = is-leap ? 29 : 28
  if day < 1 or day > max-day:
    throw "Out-of-range calendar time"
  y := month <= 2 ? year - 1 : year
  era := y >= 0 ? (y / 400) : ((y - 399) / 400)
  yoe := y - era * 400
  doy := (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1
  doe := yoe * 365 + (yoe / 4) - (yoe / 100) + doy
  days := era * 146097 + doe - 719468
  return days * 86400 + hh * 3600 + mm * 60 + ss

/**
Verifies $child's X.509 signature using $issuer-spki-der.
*/
verify-x509-signature child/ParsedX509Certificate issuer-spki-der/ByteArray -> bool:
  return (x509-signature-error_ child issuer-spki-der) == null

/**
Verifies $child's X.509 signature using $issuer-spki-der.

Returns null if the signature is valid, and otherwise the reason why it isn't.
*/
x509-signature-error_ child/ParsedX509Certificate issuer-spki-der/ByteArray -> string?:
  oid := child.sig-alg-oid
  ecdsa-hash/int? := null
  if oid == OID-ECDSA-SHA256: ecdsa-hash = EcKey.SHA-256
  else if oid == OID-ECDSA-SHA384: ecdsa-hash = EcKey.SHA-384
  else if oid == OID-ECDSA-SHA512: ecdsa-hash = EcKey.SHA-512
  if ecdsa-hash:
    if child.sig-alg-params != null: return "INVALID_ECDSA_PARAMS"
    return ecdsa-signature-error_ issuer-spki-der child.tbs-der child.signature-bytes ecdsa-hash

  rsa-hash/int? := null
  if oid == OID-RSA-SHA256: rsa-hash = RsaKey.SHA-256
  else if oid == OID-RSA-SHA384: rsa-hash = RsaKey.SHA-384
  else if oid == OID-RSA-SHA512: rsa-hash = RsaKey.SHA-512
  if rsa-hash:
    if child.sig-alg-params != DER-NULL: return "INVALID_RSA_PARAMS"
    return rsa-pkcs1-signature-error_ issuer-spki-der child.tbs-der child.signature-bytes rsa-hash

  if oid == OID-RSASSA-PSS:
    return (verify-x509-rsa-pss_ child issuer-spki-der) ? null : INVALID-SIGNATURE_
  return "UNSUPPORTED_SIGNATURE_ALGORITHM"

INVALID-SIGNATURE_ ::= "INVALID_SIGNATURE"

/**
Verifies an ECDSA $signature (DER) over $message with the P-256, P-384, or P-521
  key in $spki-der, hashing with $hash-id (`EcKey.SHA-256`, ...).

Unlike TLS 1.3 `CertificateVerify`, TLS 1.2 does not bind the hash to the curve.
*/
verify-ecdsa-spki-signature spki-der/ByteArray message/ByteArray signature/ByteArray hash-id/int -> bool:
  return (ecdsa-signature-error_ spki-der message signature hash-id) == null

/**
Verifies an RSASSA-PKCS1-v1_5 $signature over $message with the RSA key in
  $spki-der, hashing with $hash-id (`RsaKey.SHA-256`, ...).
*/
verify-rsa-pkcs1-spki-signature spki-der/ByteArray message/ByteArray signature/ByteArray hash-id/int -> bool:
  return (rsa-pkcs1-signature-error_ spki-der message signature hash-id) == null

/** Returns null if the $signature is valid, and otherwise the reason why it isn't. */
ecdsa-signature-error_ spki-der/ByteArray message/ByteArray signature/ByteArray hash-id/int -> string?:
  ok := false
  error := catch --unwind=(: is-unrecoverable-error it):
    root := DerReader spki-der
    seq := root.read-child 0x30
    if root.has-more: throw "TRAILING"
    alg := seq.read-child 0x30
    if alg.read-oid != OID-EC-PUBLIC-KEY: throw "NOT_EC"
    curve-oid := alg.read-oid
    if alg.has-more: throw "TRAILING"
    point := seq.read-bit-string-bytes
    if seq.has-more or point.is-empty: throw "TRAILING"
    valid-point := false
    if curve-oid == OID-SECP256R1:
      valid-point = (point[0] == 0x04 and point.size == 65) or ((point[0] == 0x02 or point[0] == 0x03) and point.size == 33)
    else if curve-oid == OID-SECP384R1:
      valid-point = (point[0] == 0x04 and point.size == 97) or ((point[0] == 0x02 or point[0] == 0x03) and point.size == 49)
    else if curve-oid == OID-SECP521R1:
      valid-point = (point[0] == 0x04 and point.size == 133) or ((point[0] == 0x02 or point[0] == 0x03) and point.size == 67)
    if not valid-point: throw "UNSUPPORTED_EC_CURVE"
    pub := EcKey.parse-public spki-der
    ok = pub.verify message signature --hash=hash-id
  if error: return "$error"
  return ok ? null : INVALID-SIGNATURE_

/** Returns null if the $signature is valid, and otherwise the reason why it isn't. */
rsa-pkcs1-signature-error_ spki-der/ByteArray message/ByteArray signature/ByteArray hash-id/int -> string?:
  if not (RsaPublicKey.from-spki spki-der --allow-pss-spki=false):
    return "UNSUPPORTED_RSA_KEY"
  ok := false
  error := catch --unwind=(: is-unrecoverable-error it):
    pub := RsaKey.parse-public spki-der
    ok = pub.verify message signature --hash=hash-id
  if error: return "$error"
  return ok ? null : INVALID-SIGNATURE_

verify-x509-rsa-pss_ child/ParsedX509Certificate issuer-spki-der/ByteArray -> bool:
  if not child.sig-alg-params: return false
  pss := parse-rsassa-pss-params child.sig-alg-params
  if not pss: return false
  return verify-rsa-pss issuer-spki-der child.tbs-der child.signature-bytes
      --hash-bits=pss.hash-bits
      --salt-length=pss.salt-length
      --allow-pss-spki=true

/**
Verifies a server X.509 certificate chain (leaf first), validates identity against
  $server-name, enforces CA constraints and validity periods, and returns the leaf's
  DER `SubjectPublicKeyInfo`.

Certificates are parsed lazily while walking the chain, so extra certificates
  after the trust anchor (for example cross-signed roots) are never parsed.

When $trust-roots is empty, $spki-pins alone authenticate the server ("pins
  only"): the chain must contain the leaf, or a correctly signed CA certificate,
  whose SHA-256 SPKI digest matches a pin. When $trust-roots is non-empty, the
  chain must be anchored and, if $spki-pins is non-empty, one certificate of the
  verified chain or the matched trust anchor must also match a pin.

Each pin must be a 32-byte SHA-256 digest of a DER `SubjectPublicKeyInfo`.
*/
verify-certificate-chain
    certs-der/List
    --server-name/string
    --trust-roots/List
    --spki-pins/List=[]
    --now-epoch-s/int?=null
    --verify-time/bool=true
    --allow-unsynced-clock/bool=false
    --system-clock-s/int?=null
    --verify-hostname/bool=true -> ByteArray:
  if certs-der.is-empty:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Server sent empty Certificate message")
  if certs-der.size > MAX-CERT-CHAIN-LENGTH:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain exceeds limit")
  validate-spki-pins spki-pins

  effective-now := now-epoch-s
  unsynced-clock := false
  if verify-time and effective-now == null:
    candidate := system-clock-s != null ? system-clock-s : Time.now.s-since-epoch
    if candidate >= MIN-VALID-RTC-EPOCH-S_:
      effective-now = candidate
    else if not allow-unsynced-clock:
      throw (TlsAlertException.fatal ALERT-CERTIFICATE-EXPIRED "System clock unsynchronized")
    else:
      unsynced-clock = true

  chain := LazyChain_ certs-der
  leaf := chain[0]

  check-validity_ leaf effective-now --unsynced-clock=unsynced-clock
  if leaf.has-key-usage and not leaf.ku-digital-signature:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Leaf certificate missing digitalSignature keyUsage")
  if leaf.has-ext-key-usage and not leaf.eku-server-auth:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Leaf certificate missing id-kp-serverAuth EKU")

  if verify-hostname and not matches-hostname_ leaf server-name:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Server certificate hostname mismatch for $server-name")

  pin-matched := spki-pins.is-empty or spki-matches-any_ leaf.spki-sha256 spki-pins
  if trust-roots.is-empty:
    if spki-pins.is-empty:
      throw (TlsAlertException.fatal ALERT-UNKNOWN-CA "No trust roots matched server certificate")
    if pin-matched:
      return leaf.spki-der
    // Verify chain up to a CA certificate whose SPKI matches a configured pin.
    for depth := 0; depth + 1 < chain.size; depth++:
      child := chain[depth]
      issuer := chain[depth + 1]
      validate-intermediate-ca_ issuer depth effective-now --unsynced-clock=unsynced-clock
      if child.issuer-dn-der != issuer.subject-dn-der:
        throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain issuer/subject mismatch")
      check-issued-by_ child issuer
      if spki-matches-any_ issuer.spki-sha256 spki-pins:
        return leaf.spki-der
    throw (TlsAlertException.fatal ALERT-UNKNOWN-CA "No trust roots matched server certificate")

  anchored := false
  anchor-error/string? := null
  for depth := 0; depth < chain.size; depth++:
    child := chain[depth]
    if depth > 0:
      // Intermediate CA checks for certs[depth] signing certs[depth - 1].
      validate-intermediate-ca_ child (depth - 1) effective-now --unsynced-clock=unsynced-clock

    if not pin-matched and spki-matches-any_ child.spki-sha256 spki-pins:
      pin-matched = true

    // Check if this certificate is itself a configured TrustAnchor (for intermediate/root pinning)
    // or is directly signed by a matching TrustAnchor.
    if depth > 0 and matches-trust-anchor_ child trust-roots:
      anchored = true
      break
    matched-anchor := signed-by-trust-anchor_ child trust-roots: anchor-error = it
    if matched-anchor:
      anchored = true
      if not pin-matched:
        h := Sha256
        h.add matched-anchor.spki-der
        pin-matched = spki-matches-any_ h.get spki-pins
      break

    if depth + 1 >= chain.size:
      break
    issuer := chain[depth + 1]
    if child.issuer-dn-der != issuer.subject-dn-der:
      throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain issuer/subject mismatch")
    check-issued-by_ child issuer

  if not anchored:
    details := anchor-error ? " (a trust root has the right name, but: $anchor-error)" : ""
    throw (TlsAlertException.fatal ALERT-UNKNOWN-CA "Certificate chain not anchored in trust roots$details")
  if not pin-matched:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain did not match any configured SPKI pin")

  return leaf.spki-der

/**
Checks that every entry of $pins is a 32-byte SHA-256 digest.

Throws `"INVALID_ARGUMENT: ..."` otherwise.
*/
validate-spki-pins pins/List -> none:
  pins.do: | pin |
    if pin is not ByteArray or (pin as ByteArray).size != 32:
      throw "INVALID_ARGUMENT: spki-pins entries must be 32-byte SHA-256 digests"

/** Parses certificates of a chain on first access only. */
class LazyChain_:
  ders_/List
  parsed_/List

  constructor .ders_:
    parsed_ = List ders_.size

  size -> int:
    return ders_.size

  operator [] index/int -> ParsedX509Certificate:
    cert := parsed_[index]
    if not cert:
      cert = ParsedX509Certificate.parse (ders_[index] as ByteArray)
      parsed_[index] = cert
    return cert as ParsedX509Certificate

validate-intermediate-ca_
    ca/ParsedX509Certificate
    sub-ca-depth/int
    now-epoch-s/int?
    --unsynced-clock/bool=false -> none:
  if ca.version != 3 or not ca.is-ca:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Intermediate certificate is not a v3 CA")
  if ca.has-key-usage and not ca.ku-key-cert-sign:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Intermediate CA missing keyCertSign")
  if ca.has-ext-key-usage and not ca.eku-server-auth:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Intermediate CA not permitted for serverAuth")
  if ca.path-len-constraint != null and sub-ca-depth > ca.path-len-constraint:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain exceeds pathLenConstraint")
  check-validity_ ca now-epoch-s --unsynced-clock=unsynced-clock

check-validity_ cert/ParsedX509Certificate now-epoch-s/int? --unsynced-clock/bool=false -> none:
  if now-epoch-s != null:
    if now-epoch-s < cert.not-before-epoch-s or now-epoch-s > cert.not-after-epoch-s:
      throw (TlsAlertException.fatal ALERT-CERTIFICATE-EXPIRED "Certificate expired or not yet valid")
  else if unsynced-clock:
    if cert.not-after-epoch-s < MIN-VALID-RTC-EPOCH-S_:
      throw (TlsAlertException.fatal ALERT-CERTIFICATE-EXPIRED "Certificate expired before minimum valid epoch")

matches-trust-anchor_ cert/ParsedX509Certificate trust-roots/List -> bool:
  trust-roots.do: | item |
    anchor := item as TrustAnchor
    if cert.subject-dn-der == anchor.subject-dn-der and cert.spki-der == anchor.spki-der:
      return true
  return false

/** Checks that $child is signed by the key of the $issuer certificate. */
check-issued-by_ child/ParsedX509Certificate issuer/ParsedX509Certificate -> none:
  // A verification can take a big part of a second on a microcontroller, and
  // blocks the whole process. Let other tasks run between them.
  yield
  error := x509-signature-error_ child issuer.spki-der
  if error:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain signature verification failed: $error")

/**
Returns the trust anchor that signed $child, or null.

Calls $on-error with the reason if an anchor has the name of the issuer, but the
  signature can't be verified with its key.
*/
signed-by-trust-anchor_ child/ParsedX509Certificate trust-roots/List [on-error] -> TrustAnchor?:
  trust-roots.do: | item |
    anchor := item as TrustAnchor
    if child.issuer-dn-der == anchor.subject-dn-der:
      yield  // See $check-issued-by_.
      error := x509-signature-error_ child anchor.spki-der
      if not error: return anchor
      on-error.call error
  return null

spki-matches-any_ digest/ByteArray pins/List -> bool:
  pins.do: | item |
    if item is ByteArray and constant-time-equals digest (item as ByteArray):
      return true
  return false

matches-hostname_ leaf/ParsedX509Certificate server-name/string -> bool:
  if server-name.is-empty: return false

  // IP literals (IPv4 dotted quad or IPv6, optionally in brackets) only match iPAddress SANs.
  target-ip := parse-ip-literal server-name
  if target-ip:
    leaf.ip-addresses.do: | item |
      if (item as ByteArray) == target-ip: return true
    return false

  host := server-name.to-ascii-lower
  if host.ends-with ".":
    host = host[..host.size - 1]
  if host.is-empty or (host.contains "*") or (host.contains "\x00"):
    return false

  leaf.dns-names.do: | item |
    if match-dns-pattern_ (item as string).to-ascii-lower host:
      return true
  return false

/**
Parses an IPv4 (dotted quad) or IPv6 (RFC 4291 text form, optionally enclosed
  in brackets) literal into its 4- or 16-byte network representation.

Returns `null` if $text is not an IP literal (for example a DNS host name).
*/
parse-ip-literal text/string -> ByteArray?:
  if text.is-empty: return null
  if net.IpAddress.is-valid text --accept-ipv4 --no-accept-ipv6:
    return (net.IpAddress.parse text).to-byte-array
  candidate := text
  if candidate.size >= 2 and candidate[0] == '[' and candidate[candidate.size - 1] == ']':
    candidate = candidate[1..candidate.size - 1]
  if not candidate.contains ":": return null
  return parse-ipv6_ candidate

parse-ipv6_ text/string -> ByteArray?:
  // Optional embedded IPv4 tail (for example `::ffff:192.0.2.1`).
  tail-v4/ByteArray? := null
  last-colon := text.index-of --last ":"
  if last-colon < 0: return null
  if text[last-colon + 1..].contains ".":
    v4 := text[last-colon + 1..]
    if not net.IpAddress.is-valid v4: return null
    tail-v4 = (net.IpAddress.parse v4).to-byte-array
    text = text[..last-colon + 1] + "0:0"
  if not net.IpAddress.is-valid text --no-accept-ipv4 --accept-ipv6: return null

  double := text.index-of "::"
  if double >= 0 and (text.index-of "::" (double + 1)) >= 0: return null
  head-groups := []
  tail-groups := []
  if double >= 0:
    head-text := text[..double]
    tail-text := text[double + 2..]
    if not head-text.is-empty: head-groups = head-text.split ":"
    if not tail-text.is-empty: tail-groups = tail-text.split ":"
    if head-groups.size + tail-groups.size > 7: return null
  else:
    head-groups = text.split ":"
    if head-groups.size != 8: return null

  out := ByteArray 16
  write-group := : | index/int group/string |
    if group.is-empty or group.size > 4: return null
    value := int.parse group --radix=16 --if-error=(: return null)
    out[index * 2] = value >> 8
    out[index * 2 + 1] = value & 0xff
  head-groups.size.repeat: write-group.call it head-groups[it]
  tail-start := 8 - tail-groups.size
  tail-groups.size.repeat: write-group.call (tail-start + it) tail-groups[it]
  if tail-v4: out.replace 12 tail-v4
  return out

match-dns-pattern_ pattern/string host/string -> bool:
  if pattern.is-empty or pattern.contains "\x00": return false
  if pattern == host: return true
  if not pattern.starts-with "*.": return false
  rest := pattern[2..]
  // Require at least two labels after `*.` (e.g. `*.example.com`) and no extra wildcards.
  if rest.is-empty or (rest.contains "*") or (not rest.contains "."):
    return false
  suffix := "." + rest
  if not host.ends-with suffix: return false
  prefix := host[..host.size - suffix.size]
  return (not prefix.is-empty) and (not prefix.contains ".")
