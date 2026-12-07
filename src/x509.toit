// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.ec show EcKey
import crypto.rsa show RsaKey
import crypto.sha show Sha256
import net

import .alert
import .certificate show parse-pem-certificates
import .constant-time show constant-time-equals
import .rsa-pss show DerReader verify-rsa-pss

/** Signature OIDs supported in X.509 certificate chains. */
OID-ECDSA-SHA256_ ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
OID-ECDSA-SHA384_ ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]
OID-ECDSA-SHA512_ ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]

OID-RSA-SHA256_ ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]
OID-RSA-SHA384_ ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]
OID-RSA-SHA512_ ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]
OID-RSASSA-PSS-SIG_ ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]
OID-MGF1_ ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08]

/** Hash OIDs for RSASSA-PSS parameters. */
OID-SHA256_ ::= #[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
OID-SHA384_ ::= #[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]
OID-SHA512_ ::= #[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]

/** X.509 extension and attribute OIDs. */
OID-AT-COMMON-NAME_ ::= #[0x55, 0x04, 0x03]
OID-EXT-KEY-USAGE_ ::= #[0x55, 0x1d, 0x0f]
OID-EXT-SUBJECT-ALT-NAME_ ::= #[0x55, 0x1d, 0x11]
OID-EXT-BASIC-CONSTRAINTS_ ::= #[0x55, 0x1d, 0x13]
OID-EXT-EXT-KEY-USAGE_ ::= #[0x55, 0x1d, 0x25]
OID-EXT-AUTH-KEY-ID_ ::= #[0x55, 0x1d, 0x23]
OID-EXT-SUBJ-KEY-ID_ ::= #[0x55, 0x1d, 0x0e]
OID-EXT-CRL-DIST_ ::= #[0x55, 0x1d, 0x1f]
OID-EXT-CERT-POLICIES_ ::= #[0x55, 0x1d, 0x20]
OID-EXT-AIA_ ::= #[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]
OID-EXT-SCT_ ::= #[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02]

OID-KP-SERVER-AUTH_ ::= #[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
OID-ANY-EKU_ ::= #[0x55, 0x1d, 0x25, 0x00]

/** Reasonable threshold below which an ESP32 without RTC/NTP has an unsynchronized clock. */
MIN-VALID-RTC-EPOCH-S_ ::= 1700000000  // ~2023-11-14

/** Maximum X.509 certificates allowed in a server Certificate chain. */
MAX-CERT-CHAIN-LENGTH ::= 8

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
    err := catch --unwind=(: it is TlsAlertException):
      cert = parse-der_ cert-der
    if err or not cert:
      throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Invalid X.509 certificate ($err)")
    return cert

  static parse-der_ cert-der/ByteArray -> ParsedX509Certificate:
    root := DerReader cert-der
    outer := root.read-child 0x30
    if root.has-more: throw "Trailing bytes after Certificate"

    tbs-tlv := outer.read-tlv 0x30
    tbs-der := cert-der[(tbs-tlv[3] as int)..(tbs-tlv[4] as int)]
    tbs := DerReader cert-der --from=(tbs-tlv[1] as int) --to=(tbs-tlv[2] as int)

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
    tbs.read-tlv 0x02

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

    // subject Name
    subject-dn-der := tbs.read-raw-tlv 0x30
    cn := parse-common-name_ subject-dn-der

    // subjectPublicKeyInfo
    spki-der := tbs.read-raw-tlv 0x30

    // Skip optional issuerUniqueID [1] and subjectUniqueID [2].
    if tbs.has-more and tbs.peek-tag == 0x81:
      if version == 1: throw "issuerUniqueID invalid in v1"
      tbs.read-tlv 0x81
    if tbs.has-more and tbs.peek-tag == 0x82:
      if version == 1: throw "subjectUniqueID invalid in v1"
      tbs.read-tlv 0x82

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
      else if critical:
        // Reject unknown critical extensions (including NameConstraints 2.5.29.30).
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
    parsed.has-key-usage = true
    byte0 := raw[1]
    // ASN.1 BIT STRING big-endian bit numbering: bit 0 = 0x80 (digitalSignature), bit 5 = 0x04 (keyCertSign).
    parsed.ku-digital-signature = (byte0 & 0x80) != 0
    parsed.ku-key-cert-sign = (byte0 & 0x04) != 0

  static parse-ext-key-usage_ val-bytes/ByteArray parsed/ParsedX509Certificate -> none:
    r := DerReader val-bytes
    seq := r.read-child 0x30
    if r.has-more: throw "Trailing bytes in ExtKeyUsage"
    parsed.has-ext-key-usage = true
    while seq.has-more:
      oid := seq.read-oid
      if oid == OID-KP-SERVER-AUTH_ or oid == OID-ANY-EKU_:
        parsed.eku-server-auth = true

  static parse-san_ val-bytes/ByteArray parsed/ParsedX509Certificate -> none:
    r := DerReader val-bytes
    seq := r.read-child 0x30
    if r.has-more: throw "Trailing bytes in SAN"
    while seq.has-more:
      tag := seq.peek-tag
      if tag == 0x82:
        name := seq.read-value 0x82
        parsed.dns-names.add name.to-string-non-throwing
      else if tag == 0x87:
        ip-bytes := seq.read-value 0x87
        if ip-bytes.size == 4 or ip-bytes.size == 16:
          parsed.ip-addresses.add ip-bytes
      else:
        seq.read-tlv

parse-common-name_ name-der/ByteArray -> string?:
  cn/string? := null
  catch:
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
  if month < 1 or month > 12 or day < 1 or day > 31 or hh > 23 or mm > 59 or ss > 60:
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
  oid := child.sig-alg-oid
  if oid == OID-ECDSA-SHA256_:
    return verify-ecdsa-spki_ issuer-spki-der child.tbs-der child.signature-bytes EcKey.SHA-256
  if oid == OID-ECDSA-SHA384_:
    return verify-ecdsa-spki_ issuer-spki-der child.tbs-der child.signature-bytes EcKey.SHA-384
  if oid == OID-ECDSA-SHA512_:
    return verify-ecdsa-spki_ issuer-spki-der child.tbs-der child.signature-bytes EcKey.SHA-512
  if oid == OID-RSA-SHA256_:
    return verify-rsa-pkcs1-spki_ issuer-spki-der child.tbs-der child.signature-bytes RsaKey.SHA-256
  if oid == OID-RSA-SHA384_:
    return verify-rsa-pkcs1-spki_ issuer-spki-der child.tbs-der child.signature-bytes RsaKey.SHA-384
  if oid == OID-RSA-SHA512_:
    return verify-rsa-pkcs1-spki_ issuer-spki-der child.tbs-der child.signature-bytes RsaKey.SHA-512
  if oid == OID-RSASSA-PSS-SIG_:
    return verify-x509-rsa-pss_ child issuer-spki-der
  return false

verify-ecdsa-spki_ spki-der/ByteArray message/ByteArray signature/ByteArray hash-id/int -> bool:
  ok := false
  catch:
    pub := EcKey.parse-public spki-der
    ok = pub.verify message signature --hash=hash-id
  return ok

verify-rsa-pkcs1-spki_ spki-der/ByteArray message/ByteArray signature/ByteArray hash-id/int -> bool:
  ok := false
  catch:
    pub := RsaKey.parse-public spki-der
    ok = pub.verify message signature --hash=hash-id
  return ok

verify-x509-rsa-pss_ child/ParsedX509Certificate issuer-spki-der/ByteArray -> bool:
  hash-bits/int? := null
  salt-len/int := 20
  ok := true
  catch:
    if child.sig-alg-params:
      r := DerReader child.sig-alg-params
      seq := r.read-child 0x30
      if r.has-more: throw "Trailing"

      mgf1-hash-bits := -1
      // [0] hashAlgorithm
      if seq.has-more and seq.peek-tag == 0xa0:
        w0 := seq.read-child 0xa0
        ha-seq := w0.read-child 0x30
        ha-oid := ha-seq.read-oid
        hash-bits = pss-hash-oid-to-bits_ ha-oid
        if hash-bits < 0: throw "UNSUPPORTED_HASH"
        if w0.has-more: throw "Trailing"
      // [1] maskGenAlgorithm
      if seq.has-more and seq.peek-tag == 0xa1:
        w1 := seq.read-child 0xa1
        mgf-seq := w1.read-child 0x30
        mgf-oid := mgf-seq.read-oid
        if mgf-oid != OID-MGF1_: throw "UNSUPPORTED_MGF"
        mgf-ha := mgf-seq.read-child 0x30
        mgf1-hash-bits = pss-hash-oid-to-bits_ mgf-ha.read-oid
        if mgf-seq.has-more or w1.has-more: throw "Trailing"
      // [2] saltLength
      if seq.has-more and seq.peek-tag == 0xa2:
        w2 := seq.read-child 0xa2
        sb := w2.read-integer-bytes
        if w2.has-more or sb.size > 2: throw "Invalid saltLength"
        salt-len = 0
        sb.do: salt-len = (salt-len << 8) | it
      // [3] trailerField
      if seq.has-more and seq.peek-tag == 0xa3:
        w3 := seq.read-child 0xa3
        tb := w3.read-integer-bytes
        if w3.has-more or tb.size != 1 or tb[0] != 1: throw "Invalid trailerField"
      if seq.has-more: throw "Trailing"

      if hash-bits == null or mgf1-hash-bits != hash-bits:
        ok = false
    else:
      ok = false
  if not ok or hash-bits == null: return false
  return verify-rsa-pss issuer-spki-der child.tbs-der child.signature-bytes
      --hash-bits=(hash-bits as int)
      --salt-length=salt-len

pss-hash-oid-to-bits_ oid/ByteArray -> int:
  if oid == OID-SHA256_: return 256
  if oid == OID-SHA384_: return 384
  if oid == OID-SHA512_: return 512
  return -1

/**
Verifies a server X.509 certificate chain (leaf first), validates identity against
$server-name, enforces CA constraints and validity periods, and returns the leaf's
DER `SubjectPublicKeyInfo`.
*/
verify-certificate-chain
    certs-der/List
    --server-name/string
    --trust-roots/List
    --spki-pins/List=[]
    --now-epoch-s/int?=null
    --verify-time/bool=true
    --verify-hostname/bool=true -> ByteArray:
  if certs-der.is-empty:
    throw (TlsAlertException.fatal ALERT-DECODE-ERROR "Server sent empty Certificate message")
  if certs-der.size > MAX-CERT-CHAIN-LENGTH:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain exceeds limit")

  effective-now := now-epoch-s
  if verify-time and effective-now == null:
    candidate := Time.now.s-since-epoch
    if candidate >= MIN-VALID-RTC-EPOCH-S_:
      effective-now = candidate

  parsed := List certs-der.size: ParsedX509Certificate.parse (certs-der[it] as ByteArray)
  leaf := parsed[0] as ParsedX509Certificate

  check-validity_ leaf effective-now
  if leaf.has-key-usage and not leaf.ku-digital-signature:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Leaf certificate missing digitalSignature keyUsage")
  if leaf.has-ext-key-usage and not leaf.eku-server-auth:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Leaf certificate missing id-kp-serverAuth EKU")

  if verify-hostname and not matches-hostname_ leaf server-name:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Server certificate hostname mismatch for $server-name")

  // Fast path: explicit SPKI pin match on leaf when no trust-roots are configured.
  pin-matched := spki-pins.is-empty or spki-matches-any_ leaf.spki-sha256 spki-pins
  if trust-roots.is-empty:
    if not spki-pins.is-empty and pin-matched:
      return leaf.spki-der
    throw (TlsAlertException.fatal ALERT-UNKNOWN-CA "No trust roots matched server certificate")

  anchored := false
  for depth := 0; depth < parsed.size; depth++:
    child := parsed[depth] as ParsedX509Certificate
    if not pin-matched and spki-matches-any_ child.spki-sha256 spki-pins:
      pin-matched = true

    if depth > 0:
      // Intermediate CA checks for certs[depth] signing certs[depth - 1].
      if child.version != 3 or not child.is-ca:
        throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Intermediate certificate is not a v3 CA")
      if child.has-key-usage and not child.ku-key-cert-sign:
        throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Intermediate CA missing keyCertSign")
      if child.path-len-constraint != null and (depth - 1) > child.path-len-constraint:
        throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain exceeds pathLenConstraint")
      check-validity_ child effective-now

    // Check if this certificate is itself a configured TrustAnchor (for intermediate/root pinning)
    // or is directly signed by a matching TrustAnchor.
    if depth > 0 and matches-trust-anchor_ child trust-roots:
      anchored = true
      break
    if signed-by-trust-anchor_ child trust-roots:
      anchored = true
      break

    if depth + 1 >= parsed.size:
      break
    issuer := parsed[depth + 1] as ParsedX509Certificate
    if child.issuer-dn-der != issuer.subject-dn-der:
      throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain issuer/subject mismatch")
    if not (verify-x509-signature child issuer.spki-der):
      throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain signature verification failed")

  if not anchored:
    throw (TlsAlertException.fatal ALERT-UNKNOWN-CA "Certificate chain not anchored in trust roots")
  if not pin-matched:
    throw (TlsAlertException.fatal ALERT-BAD-CERTIFICATE "Certificate chain did not match any configured SPKI pin")

  return leaf.spki-der

check-validity_ cert/ParsedX509Certificate now-epoch-s/int? -> none:
  if now-epoch-s == null: return
  if now-epoch-s < cert.not-before-epoch-s or now-epoch-s > cert.not-after-epoch-s:
    throw (TlsAlertException.fatal ALERT-CERTIFICATE-EXPIRED "Certificate expired or not yet valid")

matches-trust-anchor_ cert/ParsedX509Certificate trust-roots/List -> bool:
  trust-roots.do: | item |
    anchor := item as TrustAnchor
    if cert.subject-dn-der == anchor.subject-dn-der and cert.spki-der == anchor.spki-der:
      return true
  return false

signed-by-trust-anchor_ child/ParsedX509Certificate trust-roots/List -> bool:
  trust-roots.do: | item |
    anchor := item as TrustAnchor
    if child.issuer-dn-der == anchor.subject-dn-der:
      if verify-x509-signature child anchor.spki-der:
        return true
  return false

spki-matches-any_ digest/ByteArray pins/List -> bool:
  pins.do: | item |
    if item is ByteArray and constant-time-equals digest (item as ByteArray):
      return true
  return false

matches-hostname_ leaf/ParsedX509Certificate server-name/string -> bool:
  if server-name.is-empty: return false

  // Check if server-name is an IP literal.
  parsed-ip/net.IpAddress? := null
  catch: parsed-ip = net.IpAddress.parse server-name
  if parsed-ip:
    target-bytes := parsed-ip.to-byte-array
    leaf.ip-addresses.do: | item |
      if (item as ByteArray) == target-bytes: return true
    return false

  host := server-name.to-ascii-lower
  if host.ends-with ".":
    host = host[..host.size - 1]
  if host.is-empty: return false

  if not leaf.dns-names.is-empty or not leaf.ip-addresses.is-empty:
    leaf.dns-names.do: | item |
      if match-dns-pattern_ (item as string).to-ascii-lower host:
        return true
    return false

  if leaf.common-name:
    return match-dns-pattern_ leaf.common-name.to-ascii-lower host
  return false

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
