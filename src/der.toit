// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/**
Strict ASN.1 DER cursor, shared OIDs, and PEM certificate decoding.
*/

import encoding.base64
import io

/** OID `rsaEncryption` (1.2.840.113549.1.1.1). */
OID-RSA-ENCRYPTION ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]
/** OID `id-RSASSA-PSS` (1.2.840.113549.1.1.10), used for keys and signatures. */
OID-RSASSA-PSS ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]
/** OID `id-mgf1` (1.2.840.113549.1.1.8). */
OID-MGF1 ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08]
/** OID `sha256WithRSAEncryption`. */
OID-RSA-SHA256 ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]
/** OID `sha384WithRSAEncryption`. */
OID-RSA-SHA384 ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]
/** OID `sha512WithRSAEncryption`. */
OID-RSA-SHA512 ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]
/** OID `id-sha256`. */
OID-SHA256 ::= #[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
/** OID `id-sha384`. */
OID-SHA384 ::= #[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]
/** OID `id-sha512`. */
OID-SHA512 ::= #[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]
/** OID `ecdsa-with-SHA256`. */
OID-ECDSA-SHA256 ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
/** OID `ecdsa-with-SHA384`. */
OID-ECDSA-SHA384 ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]
/** OID `ecdsa-with-SHA512`. */
OID-ECDSA-SHA512 ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]
/** OID `id-ecPublicKey`. */
OID-EC-PUBLIC-KEY ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]
/** OID `secp256r1` / `prime256v1`. */
OID-SECP256R1 ::= #[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
/** OID `secp384r1`. */
OID-SECP384R1 ::= #[0x2b, 0x81, 0x04, 0x00, 0x22]
/** OID `secp521r1`. */
OID-SECP521R1 ::= #[0x2b, 0x81, 0x04, 0x00, 0x23]
/** DER encoding of ASN.1 `NULL`. */
DER-NULL ::= #[0x05, 0x00]

/** Position of one DER TLV inside the reader's backing $ByteArray. */
class DerTlv:
  /** Identifier octet. */
  tag/int
  /** Offset of the first TLV octet (the tag). */
  tlv-from/int
  /** Offset of the first content octet. */
  value-from/int
  /** Offset one past the last content octet (and of the TLV). */
  value-to/int

  constructor .tag .tlv-from .value-from .value-to:

/**
Strict canonical definite-length ASN.1 DER cursor over an in-memory $ByteArray.

Throws a string error (`"DER_..."`) on any malformed or non-canonical input.
*/
class DerReader:
  bytes/ByteArray
  pos/int := 0
  end/int

  // Position of the TLV most recently consumed by $next_.
  last-tag_/int := 0
  last-tlv-from_/int := 0
  last-value-from_/int := 0

  constructor .bytes --from/int=0 --to/int=bytes.size:
    pos = from
    end = to

  has-more -> bool:
    return pos < end

  peek-tag -> int:
    if pos >= end: throw "DER_EOF"
    return bytes[pos]

  /** Reads the next TLV and returns its position. */
  read-tlv expected-tag/int?=null -> DerTlv:
    next_ expected-tag
    return DerTlv last-tag_ last-tlv-from_ last-value-from_ pos

  /** Skips the next TLV. */
  skip expected-tag/int?=null -> none:
    next_ expected-tag

  /** Reads a child sub-reader constrained to the next TLV's content. */
  read-child expected-tag/int?=null -> DerReader:
    next_ expected-tag
    return DerReader bytes --from=last-value-from_ --to=pos

  /** Returns the raw bytes slice for the next TLV's value. */
  read-value expected-tag/int?=null -> ByteArray:
    next_ expected-tag
    return bytes[last-value-from_..pos]

  /** Returns the full raw TLV bytes (tag + length + value) of the next element. */
  read-raw-tlv expected-tag/int?=null -> ByteArray:
    next_ expected-tag
    return bytes[last-tlv-from_..pos]

  /** Reads a non-negative big-endian INTEGER, stripping a leading `0x00` pad. */
  read-integer-bytes -> ByteArray:
    raw := read-value 0x02
    if raw.is-empty: throw "DER_EMPTY_INTEGER"
    if (raw[0] & 0x80) != 0: throw "DER_NEGATIVE_INTEGER"
    if raw.size > 1 and raw[0] == 0x00 and (raw[1] & 0x80) == 0:
      throw "DER_NON_CANONICAL_INTEGER"
    if raw[0] == 0x00 and raw.size > 1:
      return raw[1..]
    return raw

  /** Reads a non-empty OID content slice. */
  read-oid -> ByteArray:
    oid := read-value 0x06
    if oid.is-empty: throw "DER_EMPTY_OID"
    return oid

  /** Reads a BIT STRING whose unused-bits byte is 0. */
  read-bit-string-bytes -> ByteArray:
    raw := read-value 0x03
    if raw.is-empty or raw[0] != 0: throw "DER_INVALID_BIT_STRING"
    return raw[1..]

  next_ expected-tag/int? -> none:
    if pos >= end: throw "DER_EOF"
    tlv-from := pos
    tag := bytes[pos++]
    if (tag & 0x1f) == 0x1f: throw "DER_UNSUPPORTED_HIGH_TAG"
    if expected-tag != null and tag != expected-tag:
      throw "DER_UNEXPECTED_TAG: expected $expected-tag got $tag"
    len := read-length_
    value-from := pos
    value-to := pos + len
    if value-to > end: throw "DER_TRUNCATED"
    pos = value-to
    last-tag_ = tag
    last-tlv-from_ = tlv-from
    last-value-from_ = value-from

  read-length_ -> int:
    if pos >= end: throw "DER_EOF"
    first := bytes[pos++]
    if first < 0x80: return first
    if first == 0x80: throw "DER_INDEFINITE_LENGTH"
    count := first & 0x7f
    if count > 4: throw "DER_LENGTH_TOO_LARGE"
    if pos + count > end: throw "DER_TRUNCATED"
    len := 0
    count.repeat:
      b := bytes[pos++]
      if it == 0 and b == 0: throw "DER_NON_CANONICAL_LENGTH"
      len = (len << 8) | b
    if len < 0x80: throw "DER_NON_CANONICAL_LENGTH"
    return len

/** Parses all `-----BEGIN CERTIFICATE-----` blocks from $pem into DER `ByteArray`s. */
parse-pem-certificates pem/string -> List:
  BEGIN ::= "-----BEGIN CERTIFICATE-----"
  END ::= "-----END CERTIFICATE-----"
  certs := []
  pos := 0
  while true:
    start := pem.index-of BEGIN pos
    if start < 0: break
    body-start := start + BEGIN.size
    end := pem.index-of END body-start
    if end < 0: throw "INVALID_PEM: missing END CERTIFICATE"
    b64 := strip-pem-whitespace_ pem[body-start..end]
    certs.add (base64.decode b64)
    pos = end + END.size
  if certs.is-empty:
    throw "INVALID_PEM: no CERTIFICATE blocks found"
  return certs

strip-pem-whitespace_ s/string -> ByteArray:
  out := io.Buffer
  for i := 0; i < s.size; i++:
    c := s.at --raw i
    if c == '\n' or c == '\r' or c == ' ' or c == '\t': continue
    if c > 0x7f: throw "INVALID_PEM: non-ASCII character in PEM body"
    out.write-byte c
  return out.bytes
