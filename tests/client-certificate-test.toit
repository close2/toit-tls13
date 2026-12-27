// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.ec show EcKey EcKeyPair
import crypto.rsa show RsaKey
import crypto.sha show Sha256 Sha384 Sha512
import expect show *

import ..src.certificate show CERTIFICATE-VERIFY-PAD
import ..src.client show ClientConfig
import ..src.client-certificate
import ..src.constants
import ..src.der show DerReader parse-pem-certificates
import ..src.rsa-pss show rsa-private-key-matches-spki sign-rsa-pss verify-rsa-pss

import .test-helpers

main:
  test-ecdsa EcKey.CURVE-SECP256R1 SIGNATURE-ECDSA-SECP256R1-SHA256 256
  test-ecdsa EcKey.CURVE-SECP384R1 SIGNATURE-ECDSA-SECP384R1-SHA384 384
  test-ecdsa EcKey.CURVE-SECP521R1 SIGNATURE-ECDSA-SECP521R1-SHA512 512
  test-validation
  test-rsa-key-check
  test-pem
  print "client-certificate-test: ALL PASSED"

test-ecdsa curve/string scheme/int hash-bits/int -> none:
  kp := EcKeyPair.generate --curve=curve
  cert := make-test-certificate --subject-key=kp
  client := ClientCertificate --certificates=[cert] --private-key=kp.private-key
  expect-not client.is-rsa

  // PEM input gives the same result.
  pem := ClientCertificate.from-pem --pem-chain=(to-pem-certificate cert) --private-key=kp.private-key.to-pem
  expect-equals [cert] pem.certificates

  // TLS 1.3: the hash is bound to the curve.
  all-ecdsa := [SIGNATURE-ECDSA-SECP256R1-SHA256, SIGNATURE-ECDSA-SECP384R1-SHA384, SIGNATURE-ECDSA-SECP521R1-SHA512]
  expect-equals scheme (client.select-tls13-scheme [SIGNATURE-RSA-PSS-RSAE-SHA256] + all-ecdsa)
  expect-null (client.select-tls13-scheme (all-ecdsa.filter: it != scheme))
  expect-null (client.select-tls13-scheme [SIGNATURE-RSA-PSS-RSAE-SHA256, SIGNATURE-RSA-PKCS1-SHA256])

  // TLS 1.2: the hash must be the PRF hash, whatever the curve.
  expect-equals SIGNATURE-ECDSA-SECP256R1-SHA256 (client.select-tls12-scheme all-ecdsa --hash-bits=256)
  expect-equals SIGNATURE-ECDSA-SECP384R1-SHA384 (client.select-tls12-scheme all-ecdsa --hash-bits=384)
  expect-null (client.select-tls12-scheme [SIGNATURE-ECDSA-SECP384R1-SHA384] --hash-bits=256)
  expect-null (client.select-tls12-scheme [SIGNATURE-RSA-PKCS1-SHA256] --hash-bits=256)

  // TLS 1.3 CertificateVerify signature (RFC 8446 Section 4.4.3).
  transcript-hash := ByteArray 32: it
  signature := client.sign-tls13 scheme transcript-hash
  content := CERTIFICATE-VERIFY-PAD + "TLS 1.3, client CertificateVerify".to-byte-array + #[0] + transcript-hash
  expect (kp.public-key.verify content signature --hash=hash-bits)
  expect-not (kp.public-key.verify content + #[0] signature --hash=hash-bits)

  // TLS 1.2 CertificateVerify signs the digest of the handshake messages.
  digest := sha-256_ "handshake messages".to-byte-array
  tls12-signature := client.sign-tls12 SIGNATURE-ECDSA-SECP256R1-SHA256 digest
  expect (kp.public-key.verify-digest digest tls12-signature --hash=EcKey.SHA-256)

test-validation -> none:
  kp := EcKeyPair.generate --curve=EcKey.CURVE-SECP256R1
  other := EcKeyPair.generate --curve=EcKey.CURVE-SECP256R1
  p384 := EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  cert := make-test-certificate --subject-key=kp

  expect-throws-prefix_ "INVALID_ARGUMENT":
    ClientCertificate --certificates=[] --private-key=kp.private-key
  expect-throws-prefix_ "INVALID_ARGUMENT":
    ClientCertificate --certificates=[#[]] --private-key=kp.private-key
  expect-throws-prefix_ "INVALID_ARGUMENT":
    ClientCertificate --certificates=[#[0x30, 0x00]] --private-key=kp.private-key
  // Public instead of private key.
  expect-throws-prefix_ "INVALID_ARGUMENT":
    ClientCertificate --certificates=[cert] --private-key=kp.public-key
  // Key of another certificate, on the same or another curve.
  expect-throws-prefix_ "CERTIFICATE_KEY_MISMATCH":
    ClientCertificate --certificates=[cert] --private-key=other.private-key
  expect-throws-prefix_ "CERTIFICATE_KEY_MISMATCH":
    ClientCertificate --certificates=[cert] --private-key=p384.private-key
  // RSA key for an EC certificate.
  rsa := RsaKey.generate --bits=2048
  expect-throws-prefix_ "INVALID_ARGUMENT":
    ClientCertificate --certificates=[cert] --private-key=rsa.private-key

  // The client certificate is part of the client configuration.
  client := ClientCertificate --certificates=[cert] --private-key=kp.private-key
  expect-identical client (ClientConfig --client-certificate=client).client-certificate
  expect-null (ClientConfig).client-certificate

/** A key with wrong CRT parameters is rejected when it is loaded, and not by each handshake. */
test-rsa-key-check -> none:
  rsa := RsaKey.generate --bits=2048
  private := rsa.private-key.der
  public := rsa.public-key.der
  expect (rsa-private-key-matches-spki private public)
  expect-not (rsa-private-key-matches-spki private (RsaKey.generate --bits=2048).public-key.der)

  5.repeat:
    message := #[1, 2, 3, it]
    signature := sign-rsa-pss private message --hash-bits=256
    expect (verify-rsa-pss public message signature --hash-bits=256)

  reader := (DerReader private).read-child 0x30
  // version, n, e, d, p, q, d mod (p - 1), d mod (q - 1), q^-1 mod p.
  fields := List 9: reader.read-integer-bytes
  for i := 4; i < 9; i++:
    bad := fields.copy
    bad[i] = fields[i].copy
    bad[i][bad[i].size - 1] ^= 2
    bad-der := der-seq
        bad.map: | bytes/ByteArray |
          der-tlv 0x02 ((bytes[0] & 0x80) != 0 ? #[0] + bytes : bytes)
    expect-throw "RSA_SIGNATURE_CHECK_FAILED": rsa-private-key-matches-spki bad-der public

test-pem -> none:
  der := make-test-certificate --subject-key=(EcKeyPair.generate --curve=EcKey.CURVE-SECP256R1)
  pem := to-pem-certificate der
  expect-equals [der, der] (parse-pem-certificates pem + "\r\n" + (pem.replace --all "\n" "\r\n \t"))
  // All invalid characters lead to the same error.
  ["!", "é", "€"].do: | invalid/string |
    expect-throw "OUT_OF_RANGE":
      parse-pem-certificates (pem.replace "MII" "MI$invalid")

sha-256_ data/ByteArray -> ByteArray:
  hasher := Sha256
  hasher.add data
  return hasher.get

expect-throws-prefix_ prefix/string [block] -> none:
  e := catch block
  if not (e is string and (e as string).starts-with prefix):
    throw "expected an error starting with '$prefix', got '$e'"
