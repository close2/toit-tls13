// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.ec show EcKey
import crypto.rsa show RsaKey
import crypto.sha show Sha256 Sha384 Sha512
import io

import .certificate show CERTIFICATE-VERIFY-PAD
import .constants
import .der
import .rsa-pss show RsaPrivateKey RsaPublicKey sign-rsa-pss-digest-with-key sign-rsa-pss-with-key
import .x509 show ParsedX509Certificate

/**
A certificate chain and private key that a client presents when the server
  asks for one (mutual TLS).

Supports ECDSA keys on `secp256r1` (`P-256`), `secp384r1` (`P-384`), and
  `secp521r1` (`P-521`), and RSA keys with 2048 to 4096 bits. In TLS 1.3, RSA
  keys sign with RSA-PSS; in TLS 1.2 with RSASSA-PKCS1-v1_5 or RSA-PSS,
  whichever the server accepts.

If the server doesn't accept any signature scheme that the key can produce,
  the client sends no certificate, and the server decides whether to continue.
*/
class ClientCertificate:
  static CONTEXT_ ::= "TLS 1.3, client CertificateVerify"

  /** DER-encoded X.509 certificates, leaf first, then intermediates. */
  certificates/List
  /** The private key ($EcKey or $RsaKey) of the leaf certificate. */
  private-key/any
  // The ECDSA signature scheme matching the curve, or null for RSA keys.
  ecdsa-scheme_/int?
  // Parsed RSA private key with cached blinding state, or null for EC keys.
  rsa-key_/RsaPrivateKey? := null

  /**
  Constructs a client certificate from DER $certificates (leaf first) and the
    $private-key (an $EcKey or an $RsaKey) of the leaf certificate.
  */
  constructor --.certificates/List --.private-key/any:
    if certificates.is-empty:
      throw "INVALID_ARGUMENT: certificates must not be empty"
    certificates.do: | cert |
      if cert is not ByteArray or (cert as ByteArray).is-empty:
        throw "INVALID_ARGUMENT: each certificate must be a non-empty DER ByteArray"
    leaf-spki := leaf-spki_ (certificates[0] as ByteArray)
    curve := ec-curve-oid_ leaf-spki
    if curve:
      if private-key is not EcKey or not (private-key as EcKey).is-private:
        throw "INVALID_ARGUMENT: the certificate has an EC key; private-key must be a private EcKey"
      if curve == OID-SECP256R1: ecdsa-scheme_ = SIGNATURE-ECDSA-SECP256R1-SHA256
      else if curve == OID-SECP384R1: ecdsa-scheme_ = SIGNATURE-ECDSA-SECP384R1-SHA384
      else if curve == OID-SECP521R1: ecdsa-scheme_ = SIGNATURE-ECDSA-SECP521R1-SHA512
      else: throw "UNSUPPORTED_CERTIFICATE_CURVE"
      check-ec-key_ leaf-spki (private-key as EcKey) ecdsa-scheme_
    else:
      if private-key is not RsaKey or not (private-key as RsaKey).is-private:
        throw "INVALID_ARGUMENT: the certificate has an RSA key; private-key must be a private RsaKey"
      ecdsa-scheme_ = null
      public := RsaPublicKey.from-spki leaf-spki
      if not public:
        throw "CERTIFICATE_KEY_MISMATCH: leaf certificate does not match private key"
      parsed-rsa/RsaPrivateKey? := null
      err := catch --unwind=(: is-unrecoverable-error it):
        parsed-rsa = RsaPrivateKey.parse (private-key as RsaKey).der
      if err or not parsed-rsa:
        throw "UNSUPPORTED_CERTIFICATE_KEY: $err"
      if parsed-rsa.modulus != public.modulus or parsed-rsa.exponent != public.exponent:
        parsed-rsa.clear
        throw "CERTIFICATE_KEY_MISMATCH: leaf certificate does not match private key"
      probe := ByteArray public.modulus.size
      probe[probe.size - 1] = 2
      trial-err := catch --unwind=(: is-unrecoverable-error it):
        parsed-rsa.sign-raw probe
      if trial-err:
        parsed-rsa.clear
        throw "UNSUPPORTED_CERTIFICATE_KEY: $trial-err"
      rsa-key_ = parsed-rsa

  /**
  Constructs a client certificate from a PEM chain $pem-chain (leaf first) and
    the PEM or DER $private-key of the leaf certificate, optionally encrypted
    with $password.
  */
  constructor.from-pem --pem-chain/string --private-key/io.Data --password/string="":
    certs := parse-pem-certificates pem-chain
    is-ec := (ec-curve-oid_ (leaf-spki_ certs[0])) != null
    key := is-ec
        ? EcKey.parse-private private-key --password=password
        : RsaKey.parse-private private-key --password=password
    return ClientCertificate --certificates=certs --private-key=key

  /** Whether the key is an RSA key. */
  is-rsa -> bool:
    return ecdsa-scheme_ == null

  /**
  The scheme for a TLS 1.3 `CertificateVerify`, chosen from the server's
    $accepted schemes, or `null` if the key can't produce any of them.
  */
  select-tls13-scheme accepted/List -> int?:
    if ecdsa-scheme_: return (accepted.contains ecdsa-scheme_) ? ecdsa-scheme_ : null
    [SIGNATURE-RSA-PSS-RSAE-SHA256, SIGNATURE-RSA-PSS-RSAE-SHA384, SIGNATURE-RSA-PSS-RSAE-SHA512].do:
      if accepted.contains it: return it
    return null

  /**
  The scheme for a TLS 1.2 `CertificateVerify`, chosen from the server's
    $accepted schemes, or `null`.

  When $hash-bits is given, only that hash size is considered. Otherwise all
    supported SHA-2 hashes are tried, starting with $preferred-hash-bits (the
    PRF hash, which avoids keeping an extra running transcript hash when
    accepted) and, for ECDSA keys, the curve's natural hash.
  */
  select-tls12-scheme accepted/List --hash-bits/int?=null --preferred-hash-bits/int?=null -> int?:
    hash-order := []
    if hash-bits != null:
      hash-order.add hash-bits
    else:
      if preferred-hash-bits != null: hash-order.add preferred-hash-bits
      if ecdsa-scheme_:
        curve-hash := scheme-hash-bits_ ecdsa-scheme_
        if not hash-order.contains curve-hash: hash-order.add curve-hash
      [256, 384, 512].do:
        if not hash-order.contains it: hash-order.add it
    hash-order.do: | bits/int |
      if ecdsa-scheme_:
        // In TLS 1.2, ECDSA schemes only fix the hash, not the curve.
        scheme := ecdsa-scheme-for-hash_ bits
        if scheme and accepted.contains scheme: return scheme
      else:
        [rsa-pkcs1-scheme-for-hash_ bits, rsa-pss-scheme-for-hash_ bits].do:
          if it and accepted.contains it: return it
    return null

  /**
  Signs a TLS 1.3 client `CertificateVerify` (RFC 8446 Section 4.4.3) over
    the $transcript-hash with the $scheme.
  */
  sign-tls13 scheme/int transcript-hash/ByteArray -> ByteArray:
    content := ByteArray (CERTIFICATE-VERIFY-PAD.size + CONTEXT_.size + 1 + transcript-hash.size)
    content.replace 0 CERTIFICATE-VERIFY-PAD
    content.replace CERTIFICATE-VERIFY-PAD.size CONTEXT_
    content.replace (content.size - transcript-hash.size) transcript-hash
    hash-bits := scheme-hash-bits_ scheme
    if is-rsa:
      return sign-rsa-pss-with-key (rsa-key_ as RsaPrivateKey) content --hash-bits=hash-bits
    return (private-key as EcKey).sign-digest (digest_ hash-bits content) --hash=hash-bits

  /**
  Signs a TLS 1.2 client `CertificateVerify` (RFC 5246 Section 7.4.8) with
    the $scheme, given the $digest of the handshake messages.
  */
  sign-tls12 scheme/int digest/ByteArray -> ByteArray:
    hash-bits := scheme-hash-bits_ scheme
    if not is-rsa:
      return (private-key as EcKey).sign-digest digest --hash=hash-bits
    if scheme == (rsa-pss-scheme-for-hash_ hash-bits):
      return sign-rsa-pss-digest-with-key (rsa-key_ as RsaPrivateKey) digest --hash-bits=hash-bits
    return (private-key as RsaKey).sign-digest digest --hash=hash-bits

  /**
  Zeroes all stored private key material and cached RSA blinding state.
  */
  clear -> none:
    if is-rsa:
      (private-key as RsaKey).der.fill 0
      if rsa-key_:
        rsa-key_.clear
        rsa-key_ = null
    else:
      (private-key as EcKey).der.fill 0

  static scheme-hash-bits_ scheme/int -> int:
    if scheme == SIGNATURE-ECDSA-SECP256R1-SHA256 or scheme == SIGNATURE-RSA-PKCS1-SHA256
        or scheme == SIGNATURE-RSA-PSS-RSAE-SHA256:
      return 256
    if scheme == SIGNATURE-ECDSA-SECP384R1-SHA384 or scheme == SIGNATURE-RSA-PKCS1-SHA384
        or scheme == SIGNATURE-RSA-PSS-RSAE-SHA384:
      return 384
    if scheme == SIGNATURE-ECDSA-SECP521R1-SHA512 or scheme == SIGNATURE-RSA-PKCS1-SHA512
        or scheme == SIGNATURE-RSA-PSS-RSAE-SHA512:
      return 512
    throw "UNSUPPORTED_SIGNATURE_SCHEME: $scheme"

  static ecdsa-scheme-for-hash_ hash-bits/int -> int?:
    if hash-bits == 256: return SIGNATURE-ECDSA-SECP256R1-SHA256
    if hash-bits == 384: return SIGNATURE-ECDSA-SECP384R1-SHA384
    if hash-bits == 512: return SIGNATURE-ECDSA-SECP521R1-SHA512
    return null

  static rsa-pkcs1-scheme-for-hash_ hash-bits/int -> int?:
    if hash-bits == 256: return SIGNATURE-RSA-PKCS1-SHA256
    if hash-bits == 384: return SIGNATURE-RSA-PKCS1-SHA384
    if hash-bits == 512: return SIGNATURE-RSA-PKCS1-SHA512
    return null

  static rsa-pss-scheme-for-hash_ hash-bits/int -> int?:
    if hash-bits == 256: return SIGNATURE-RSA-PSS-RSAE-SHA256
    if hash-bits == 384: return SIGNATURE-RSA-PSS-RSAE-SHA384
    if hash-bits == 512: return SIGNATURE-RSA-PSS-RSAE-SHA512
    return null

  static digest_ hash-bits/int data/ByteArray -> ByteArray:
    hasher := hash-bits == 256 ? Sha256 : (hash-bits == 384 ? Sha384 : Sha512)
    hasher.add data
    return hasher.get

  static leaf-spki_ leaf-der/ByteArray -> ByteArray:
    leaf/ParsedX509Certificate? := null
    err := catch --unwind=(: is-unrecoverable-error it):
      leaf = ParsedX509Certificate.parse leaf-der
    if err or not leaf:
      throw "INVALID_ARGUMENT: leaf certificate is not valid X.509 DER ($err)"
    return leaf.spki-der

  /** The curve OID of an EC $spki-der, or `null` if it isn't an EC key. */
  static ec-curve-oid_ spki-der/ByteArray -> ByteArray?:
    curve/ByteArray? := null
    catch --unwind=(: is-unrecoverable-error it):
      alg := ((DerReader spki-der).read-child 0x30).read-child 0x30
      if alg.read-oid == OID-EC-PUBLIC-KEY: curve = alg.read-oid
    return curve

  static check-ec-key_ leaf-spki/ByteArray key/EcKey scheme/int -> none:
    hash-bits := scheme-hash-bits_ scheme
    probe := ByteArray hash-bits / 8
    verified := false
    catch --unwind=(: is-unrecoverable-error it):
      signature := key.sign-digest probe --hash=hash-bits
      verified = (EcKey.parse-public leaf-spki).verify-digest probe signature --hash=hash-bits
    if not verified:
      throw "CERTIFICATE_KEY_MISMATCH: leaf certificate does not match private key"
