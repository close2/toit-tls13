// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.ec show EcKey EcKeyPair
import expect show *

import ..src.tls13
import ..src.x509
import .test-helpers

/** Builds a chain leaf <- intermediate <- root. */
class Pki:
  root-key/EcKeyPair ::= EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  intermediate-key/EcKeyPair ::= EcKeyPair.generate --curve=EcKey.CURVE-SECP384R1
  root/ByteArray ::= ?
  intermediate/ByteArray ::= ?
  leaf/ByteArray ::= ?

  constructor:
    root = make-test-certificate --subject-key=root-key --subject-cn="Root" --is-ca
    intermediate = make-test-certificate --subject-key=intermediate-key --issuer-key=root-key
        --subject-cn="Intermediate"
        --issuer-cn="Root"
        --is-ca
    leaf = make-test-certificate --issuer-key=intermediate-key
        --subject-key=(EcKeyPair.generate --curve=EcKey.CURVE-SECP256R1)
        --issuer-cn="Intermediate"
        --dns-names=["test.local"]

verify chain/List root/ByteArray -> none:
  verify-certificate-chain chain --server-name="test.local" --trust-roots=[TrustAnchor.from-der root]

expect-alert description/int text/string [block] -> none:
  error := catch: block.call
  expect error is TlsAlertException
  expect-equals description (error as TlsAlertException).description
  if not "$error".contains text: throw "Expected '$text' in '$error'"

/** Other tasks run between the signature checks of a chain. */
test-other-tasks-run pki/Pki -> none:
  count := 0
  done := false
  task::
    while not done:
      count++
      yield
  try:
    yield
    start := count
    verify [pki.leaf, pki.intermediate] pki.root
    // One turn before each of the two signatures.
    expect count - start >= 2
  finally:
    done = true

test-reasons pki/Pki -> none:
  other := Pki

  // The names match, but the keys don't.
  expect-alert ALERT-BAD-CERTIFICATE "verification failed: INVALID_SIGNATURE":
    verify [pki.leaf, other.intermediate] other.root
  expect-alert ALERT-UNKNOWN-CA "a trust root has the right name, but: INVALID_SIGNATURE":
    verify [pki.leaf, pki.intermediate] other.root

  // No trust root with the right name.
  expect-alert ALERT-UNKNOWN-CA "not anchored in trust roots":
    verify [pki.leaf] pki.root

  // A public key that can't be parsed.
  child := ParsedX509Certificate.parse pki.leaf
  spki := (ParsedX509Certificate.parse pki.intermediate).spki-der
  expect-null (x509-signature-error_ child spki)
  expect (verify-x509-signature child spki)
  bad-point := spki.copy
  bad-point[bad-point.size - 1] ^= 1  // Not on the curve.
  reason := x509-signature-error_ child bad-point
  expect-not-null reason
  expect reason != "INVALID_SIGNATURE"
  expect-not (verify-x509-signature child bad-point)
  expect-equals "NOT_EC"
      x509-signature-error_ child (der-seq [der-seq [der-tlv 0x06 #[0x2a, 0x03]], der-tlv 0x03 #[0, 4]])

main:
  pki := Pki
  verify [pki.leaf, pki.intermediate] pki.root
  test-other-tasks-run pki
  test-reasons pki
  print "certificate-chain-test: ALL PASSED"
