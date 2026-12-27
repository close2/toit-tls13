// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.ec show EcKey
import crypto.sha show Sha384 Sha512
import io

import .constants
import .der
import .x509 show ParsedX509Certificate

/** The 64 `0x20` bytes that prefix every `CertificateVerify` signed content (RFC 8446 Section 4.4.3). */
CERTIFICATE-VERIFY-PAD ::= ByteArray 64: 0x20

/**
Server X.509 certificate chain and matching ECDSA private key (`secp384r1` or `secp521r1`).
*/
class CertificateChain:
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
    leaf-spki := extract-leaf-spki_ (certificates[0] as ByteArray)
    detected := detect-signature-scheme_ leaf-spki
    if signature-scheme and signature-scheme != detected:
      throw "INVALID_ARGUMENT: signature-scheme does not match private key curve"
    verify-leaf-matches-key_ leaf-spki private-key detected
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
    hasher.add CERTIFICATE-VERIFY-PAD
    hasher.add context
    hasher.add #[0x00]
    hasher.add transcript-hash
    digest := hasher.get
    return private-key.sign-digest digest --hash=hash-alg

  /**
  Zeroes the stored private key bytes.
  */
  clear -> none:
    private-key.der.fill 0

  static extract-leaf-spki_ leaf-der/ByteArray -> ByteArray:
    leaf/ParsedX509Certificate? := null
    err := catch --unwind=(: is-unrecoverable-error it):
      leaf = ParsedX509Certificate.parse leaf-der
    if err or not leaf:
      throw "INVALID_ARGUMENT: leaf certificate is not valid X.509 DER ($err)"
    return leaf.spki-der

  /** Returns the TLS SignatureScheme matching the EC curve of $spki-der. */
  static detect-signature-scheme_ spki-der/ByteArray -> int:
    curve-oid/ByteArray? := null
    catch --unwind=(: is-unrecoverable-error it):
      seq := (DerReader spki-der).read-child 0x30
      alg := seq.read-child 0x30
      if alg.read-oid == OID-EC-PUBLIC-KEY:
        curve-oid = alg.read-oid
    if curve-oid == OID-SECP384R1: return SIGNATURE-ECDSA-SECP384R1-SHA384
    if curve-oid == OID-SECP521R1: return SIGNATURE-ECDSA-SECP521R1-SHA512
    throw "UNSUPPORTED_CERTIFICATE_CURVE: secp384r1 or secp521r1 required"

  static verify-leaf-matches-key_ leaf-spki/ByteArray private-key/EcKey scheme/int -> none:
    is-p384 := scheme == SIGNATURE-ECDSA-SECP384R1-SHA384
    hash-alg := is-p384 ? EcKey.SHA-384 : EcKey.SHA-512
    probe-digest := ByteArray (is-p384 ? 48 : 64)
    verified := false
    catch --unwind=(: is-unrecoverable-error it):
      probe-sig := private-key.sign-digest probe-digest --hash=hash-alg
      leaf-pub := EcKey.parse-public leaf-spki
      verified = leaf-pub.verify-digest probe-digest probe-sig --hash=hash-alg
    if not verified:
      throw "CERTIFICATE_KEY_MISMATCH: leaf certificate does not match private key"
