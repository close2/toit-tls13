// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.ec show EcKey
import crypto.sha show Sha384 Sha512
import encoding.base64
import io

/** TLS 1.3 SignatureScheme `ecdsa_secp384r1_sha384` (`0x0503`). */
SIGNATURE-ECDSA-SECP384R1-SHA384 ::= 0x0503
/** TLS 1.3 SignatureScheme `ecdsa_secp521r1_sha512` (`0x0603`). */
SIGNATURE-ECDSA-SECP521R1-SHA512 ::= 0x0603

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

strip-pem-whitespace_ s/string -> string:
  out := io.Buffer
  s.do: | c |
    if c != '\n' and c != '\r' and c != ' ' and c != '\t':
      out.write-byte c
  return out.bytes.to-string

/**
Server X.509 certificate chain and matching ECDSA private key (`secp384r1` or `secp521r1`).
*/
class CertificateChain:
  static OID-SECP384R1_ ::= #[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]
  static OID-SECP521R1_ ::= #[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23]
  static SPKI-P384-PREFIX_ ::= #[
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
  ]
  static SPKI-P384-SIZE_ ::= 120
  static SPKI-P521-PREFIX_ ::= #[
    0x30, 0x81, 0x9b, 0x30, 0x10, 0x06, 0x07, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05,
    0x2b, 0x81, 0x04, 0x00, 0x23, 0x03, 0x81, 0x86, 0x00,
  ]
  static SPKI-P521-SIZE_ ::= 158
  static SERVER-CONTEXT_ ::= "TLS 1.3, server CertificateVerify"
  static CLIENT-CONTEXT_ ::= "TLS 1.3, client CertificateVerify"

  /** Ordered list of DER-encoded X.509 certificates (leaf first, intermediates after). */
  certificates/List
  /** Parsed EC private key corresponding to `certificates[0]`. */
  private-key/EcKey
  /** Negotiated TLS 1.3 SignatureScheme matching $private-key's curve. */
  signature-scheme/int

  /**
  Creates a certificate chain from pre-encoded DER $certificates and a parsed $private-key.

  The $private-key must use `secp384r1` (`P-384`) or `secp521r1` (`P-521`), and
  its public key must match the leaf certificate `certificates[0]`.
  */
  constructor --.certificates/List --.private-key/EcKey --signature-scheme/int?=null:
    if certificates.is-empty:
      throw "INVALID_ARGUMENT: certificates must not be empty"
    certificates.do: | cert |
      if cert is not ByteArray or (cert as ByteArray).is-empty:
        throw "INVALID_ARGUMENT: each certificate must be a non-empty DER ByteArray"
    if not private-key.is-private:
      throw "INVALID_ARGUMENT: private-key must be a private EcKey"
    detected := detect-signature-scheme_ private-key.der
    if signature-scheme and signature-scheme != detected:
      throw "INVALID_ARGUMENT: signature-scheme does not match private key curve"
    verify-leaf-matches-key_ (certificates[0] as ByteArray) private-key detected
    this.signature-scheme = detected

  /**
  Creates a certificate chain from a concatenated PEM $pem-chain (leaf first)
  and a PEM or DER $private-key.
  */
  constructor.from-pem
      --pem-chain/string
      --private-key/io.Data
      --password/string="":
    certs := parse-pem-certificates pem-chain
    key := EcKey.parse-private private-key --password=password
    return CertificateChain --certificates=certs --private-key=key

  /**
  Signs a TLS 1.3 `CertificateVerify` payload over $transcript-hash
  per RFC 8446 Section 4.4.3.
  */
  sign-certificate-verify transcript-hash/ByteArray --is-server/bool=true -> ByteArray:
    context := is-server ? SERVER-CONTEXT_ : CLIENT-CONTEXT_
    hasher := signature-scheme == SIGNATURE-ECDSA-SECP384R1-SHA384 ? Sha384 : Sha512
    hash-alg := signature-scheme == SIGNATURE-ECDSA-SECP384R1-SHA384 ? EcKey.SHA-384 : EcKey.SHA-512
    64.repeat: hasher.add #[0x20]
    hasher.add context
    hasher.add #[0x00]
    hasher.add transcript-hash
    digest := hasher.get
    return private-key.sign-digest digest --hash=hash-alg

  static detect-signature-scheme_ der/ByteArray -> int:
    if (find-bytes_ der OID-SECP384R1_ 0) >= 0:
      return SIGNATURE-ECDSA-SECP384R1-SHA384
    if (find-bytes_ der OID-SECP521R1_ 0) >= 0:
      return SIGNATURE-ECDSA-SECP521R1-SHA512
    throw "UNSUPPORTED_CERTIFICATE_CURVE: secp384r1 or secp521r1 required"

  static verify-leaf-matches-key_ leaf-der/ByteArray private-key/EcKey scheme/int -> none:
    spki-prefix := scheme == SIGNATURE-ECDSA-SECP384R1-SHA384 ? SPKI-P384-PREFIX_ : SPKI-P521-PREFIX_
    spki-size := scheme == SIGNATURE-ECDSA-SECP384R1-SHA384 ? SPKI-P384-SIZE_ : SPKI-P521-SIZE_
    hash-alg := scheme == SIGNATURE-ECDSA-SECP384R1-SHA384 ? EcKey.SHA-384 : EcKey.SHA-512
    probe-digest := ByteArray (scheme == SIGNATURE-ECDSA-SECP384R1-SHA384 ? 48 : 64)
    probe-sig := private-key.sign-digest probe-digest --hash=hash-alg

    offset := 0
    while true:
      idx := find-bytes_ leaf-der spki-prefix offset
      if idx < 0: break
      if idx + spki-size <= leaf-der.size:
        verified := false
        catch --unwind=(: it == "ALLOCATION_FAILED"):
          leaf-pub := EcKey.parse-public leaf-der[idx .. idx + spki-size]
          verified = leaf-pub.verify-digest probe-digest probe-sig --hash=hash-alg
        if verified: return
      offset = idx + 1
    throw "CERTIFICATE_KEY_MISMATCH: leaf certificate does not match private key"

  static find-bytes_ haystack/ByteArray needle/ByteArray start/int -> int:
    if needle.size > haystack.size or start < 0: return -1
    limit := haystack.size - needle.size
    for i := start; i <= limit; i++:
      matched := true
      for j := 0; j < needle.size; j++:
        if haystack[i + j] != needle[j]:
          matched = false
          break
      if matched: return i
    return -1
